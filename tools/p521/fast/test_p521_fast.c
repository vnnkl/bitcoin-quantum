/*
 * Differential test for tools/p521/fast against OpenSSL (secp521r1).
 *
 * Covers:
 *   1. Exact match with tools/p521/p521_bench.c's Schnorr test vector.
 *   2. Field arithmetic (add, sub, neg, mul, sqr, inv, sqrt, reduce, normalize,
 *      equal, is_zero, is_odd, from_bytes/to_bytes, aliasing) against BIGNUM on
 *      edge values (0, 1, p-1, p, 2^521-1 boundaries, limb overflows, all-ones
 *      limbs) and random inputs.
 *   3. Compressed SEC1 point decoding edge and random inputs vs EC_POINT_oct2point.
 *   4. Extreme scalar / subgroup / point-collision edge cases (Fibonacci e for
 *      worst-case Euclidean quotients, e around sqrt(n), e=0, s=0, s>=n, e>=n,
 *      R.x>=p, odd-y R, off-curve points, point-at-infinity results, P = +-k*G,
 *      and every single bit flip in s, R.x, e, and compressed pubkey).
 *   5. N random key/challenge/signature triples (default 100,000) generated with
 *      OpenSSL: accepts every valid one, rejects mutated ones, and agrees with
 *      OpenSSL EC_POINT math on every single case.
 *   6. Public keys and R with equal y and different x, so the point additions see
 *      r == 0 with h != 0. Test builds count those additions and the run fails if
 *      too few happened.
 *   7. fast-x86 build only: the assembly kernels and fe64_reduce_weak on inputs
 *      built to take their carry branches, compared limb for limb with a BIGNUM
 *      model (test_p521_x86_kernels.h).
 *
 * Usage: test_p521_fast [num_random_triples] [num_threads]
 */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "p521_fast.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef P521_COUNT_FALLBACKS
extern int p521_fast_get_fallback_counts(uint64_t *h0, uint64_t *d0);
extern void p521_fast_get_equal_y_counts(uint64_t *add, uint64_t *dbl_add);
#endif

/* Fewest equal-y additions each group of equal-y cases must produce, per addition routine. */
#define EQUAL_Y_MIN_HITS 100

static void fail(const char *msg, long idx) {
    if (idx >= 0)
        fprintf(stderr, "FAIL [%ld]: %s\n", idx, msg);
    else
        fprintf(stderr, "FAIL: %s\n", msg);
    exit(1);
}

/* Deterministic xoshiro256** PRNG seeded with splitmix64. */
typedef struct {
    uint64_t s[4];
} rng_t;

static uint64_t splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void rng_seed(rng_t *r, uint64_t seed) {
    for (int i = 0; i < 4; ++i)
        r->s[i] = splitmix64(&seed);
}

static uint64_t rng_u64(rng_t *r) {
    uint64_t *s = r->s;
    uint64_t x = s[1] * 5;
    uint64_t res = ((x << 7) | (x >> 57)) * 9;
    uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = (s[3] << 45) | (s[3] >> 19);
    return res;
}

static void rng_bytes(rng_t *r, unsigned char *out, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint64_t v = rng_u64(r);
        for (int b = 0; b < 8 && i < len; ++b) {
            out[i++] = (unsigned char)(v & 0xff);
            v >>= 8;
        }
    }
}

#if defined(__x86_64__) && defined(P521_FAST_X86)
#include "test_p521_x86_kernels.h"
#endif

static void bn_to_66(const BIGNUM *v, unsigned char out[P521_FIELD_BYTES]) {
    if (BN_bn2binpad(v, out, P521_FIELD_BYTES) != P521_FIELD_BYTES)
        fail("BN_bn2binpad failed", -1);
}

/* Convert arbitrary radix-2^58 p521_fe (even with UINT64_MAX limbs) to BIGNUM mod p. */
static void fe_to_bn_mod(BIGNUM *out, const p521_fe *a, const BIGNUM *p, BN_CTX *ctx) {
    BIGNUM *tmp = BN_new();
    BN_zero(out);
    for (int i = 8; i >= 0; --i) {
        if (!BN_lshift(out, out, 58) || !BN_set_word(tmp, a->v[i]) || !BN_add(out, out, tmp))
            fail("fe_to_bn_mod failed", -1);
    }
    if (!BN_nnmod(out, out, p, ctx))
        fail("fe_to_bn_mod nnmod failed", -1);
    BN_free(tmp);
}

static void check_fe_eq_bn(const p521_fe *got, const BIGNUM *want, const char *what, long idx) {
    unsigned char gb[P521_FIELD_BYTES], wb[P521_FIELD_BYTES];
    p521_fe_to_bytes(gb, got);
    bn_to_66(want, wb);
    if (memcmp(gb, wb, P521_FIELD_BYTES) != 0)
        fail(what, idx);
}

static void check_fe_reduced_bounds(const p521_fe *a, long idx) {
    const uint64_t m58 = 0x03ffffffffffffffULL;
    const uint64_t m57 = 0x01ffffffffffffffULL;
    for (int i = 0; i < 8; ++i)
        if (a->v[i] > m58)
            fail("p521_fe_reduce limb 0..7 out of range", idx);
    if (a->v[8] > m57)
        fail("p521_fe_reduce limb 8 out of range", idx);
}

static void check_fe_canonical_bounds(const p521_fe *a, long idx) {
    const uint64_t m58 = 0x03ffffffffffffffULL;
    const uint64_t m57 = 0x01ffffffffffffffULL;
    check_fe_reduced_bounds(a, idx);
    if (a->v[0] == m58 && a->v[1] == m58 && a->v[2] == m58 && a->v[3] == m58 &&
        a->v[4] == m58 && a->v[5] == m58 && a->v[6] == m58 && a->v[7] == m58 &&
        a->v[8] == m57)
        fail("p521_fe_normalize returned p instead of 0", idx);
}

static void check_unary_field(const p521_fe *a, const BIGNUM *p, BN_CTX *ctx, long idx, int do_exp) {
    BIGNUM *ba = BN_new(), *br = BN_new(), *bs = BN_new(), *bchk = BN_new();
    fe_to_bn_mod(ba, a, p, ctx);

    p521_fe red = *a;
    p521_fe_reduce(&red);
    check_fe_reduced_bounds(&red, idx);
    check_fe_eq_bn(&red, ba, "fe_reduce mismatch", idx);

    p521_fe norm = *a;
    p521_fe_normalize(&norm);
    check_fe_canonical_bounds(&norm, idx);
    check_fe_eq_bn(&norm, ba, "fe_normalize mismatch", idx);

    if (p521_fe_is_zero(a) != BN_is_zero(ba))
        fail("fe_is_zero mismatch", idx);
    if (p521_fe_is_odd(a) != BN_is_odd(ba))
        fail("fe_is_odd mismatch", idx);

    unsigned char buf[P521_FIELD_BYTES];
    p521_fe rt;
    p521_fe_to_bytes(buf, a);
    if (!p521_fe_from_bytes(&rt, buf) || !p521_fe_equal(&rt, a))
        fail("fe_to_bytes/from_bytes round-trip failed", idx);

    p521_fe neg, neg_alias = *a;
    p521_fe_neg(&neg, a);
    p521_fe_neg(&neg_alias, &neg_alias);
    BN_zero(br);
    BN_mod_sub(br, br, ba, p, ctx);
    check_fe_eq_bn(&neg, br, "fe_neg mismatch", idx);
    if (!p521_fe_equal(&neg, &neg_alias))
        fail("fe_neg alias mismatch", idx);

    p521_fe sq, sq_alias = *a;
    p521_fe_sqr(&sq, a);
    p521_fe_sqr(&sq_alias, &sq_alias);
    BN_mod_sqr(br, ba, p, ctx);
    check_fe_eq_bn(&sq, br, "fe_sqr mismatch", idx);
    if (!p521_fe_equal(&sq, &sq_alias))
        fail("fe_sqr alias mismatch", idx);

    if (do_exp) {
        p521_fe inv, inv_alias = *a;
        p521_fe_inv(&inv, a);
        p521_fe_inv(&inv_alias, &inv_alias);
        check_fe_canonical_bounds(&inv, idx);
        if (!p521_fe_equal(&inv, &inv_alias))
            fail("fe_inv alias mismatch", idx);
        if (BN_is_zero(ba)) {
            if (!p521_fe_is_zero(&inv))
                fail("fe_inv(0) != 0", idx);
        } else {
            if (!BN_mod_inverse(br, ba, p, ctx))
                fail("BN_mod_inverse failed", idx);
            check_fe_eq_bn(&inv, br, "fe_inv mismatch", idx);
        }

        p521_fe root, root_alias = *a;
        int ok = p521_fe_sqrt(&root, a);
        int ok_alias = p521_fe_sqrt(&root_alias, &root_alias);
        if (ok != ok_alias)
            fail("fe_sqrt alias return mismatch", idx);
        int bn_ok = (BN_mod_sqrt(bs, ba, p, ctx) != NULL);
        if (ok != bn_ok)
            fail("fe_sqrt residue status mismatch", idx);
        if (ok) {
            check_fe_canonical_bounds(&root, idx);
            if (!p521_fe_equal(&root, &root_alias))
                fail("fe_sqrt alias value mismatch", idx);
            p521_fe r2;
            p521_fe_sqr(&r2, &root);
            check_fe_eq_bn(&r2, ba, "fe_sqrt squared mismatch", idx);
        }
    }

    BN_free(ba); BN_free(br); BN_free(bs); BN_free(bchk);
}

static void check_binary_field(const p521_fe *a, const p521_fe *b, const BIGNUM *p, BN_CTX *ctx, long idx) {
    BIGNUM *ba = BN_new(), *bb = BN_new(), *br = BN_new();
    fe_to_bn_mod(ba, a, p, ctx);
    fe_to_bn_mod(bb, b, p, ctx);

    if (p521_fe_equal(a, b) != (BN_cmp(ba, bb) == 0))
        fail("fe_equal mismatch", idx);

    p521_fe out, al = *a, bl = *b;
    p521_fe_add(&out, a, b);
    p521_fe_add(&al, &al, b);
    p521_fe_add(&bl, a, &bl);
    BN_mod_add(br, ba, bb, p, ctx);
    check_fe_eq_bn(&out, br, "fe_add mismatch", idx);
    if (!p521_fe_equal(&out, &al) || !p521_fe_equal(&out, &bl))
        fail("fe_add alias mismatch", idx);

    al = *a; bl = *b;
    p521_fe_sub(&out, a, b);
    p521_fe_sub(&al, &al, b);
    p521_fe_sub(&bl, a, &bl);
    BN_mod_sub(br, ba, bb, p, ctx);
    check_fe_eq_bn(&out, br, "fe_sub mismatch", idx);
    if (!p521_fe_equal(&out, &al) || !p521_fe_equal(&out, &bl))
        fail("fe_sub alias mismatch", idx);

    al = *a; bl = *b;
    p521_fe_mul(&out, a, b);
    p521_fe_mul(&al, &al, b);
    p521_fe_mul(&bl, a, &bl);
    BN_mod_mul(br, ba, bb, p, ctx);
    check_fe_eq_bn(&out, br, "fe_mul mismatch", idx);
    if (!p521_fe_equal(&out, &al) || !p521_fe_equal(&out, &bl))
        fail("fe_mul alias mismatch", idx);

    BN_free(ba); BN_free(bb); BN_free(br);
}

static size_t test_field_layer(const BIGNUM *p, BN_CTX *ctx) {
    const uint64_t m58 = 0x03ffffffffffffffULL;
    const uint64_t m57 = 0x01ffffffffffffffULL;
    p521_fe edges[80];
    size_t ne = 0;

    memset(&edges[ne], 0, sizeof(p521_fe)); ne++; /* 0 */
    memset(&edges[ne], 0, sizeof(p521_fe)); edges[ne++].v[0] = 1; /* 1 */
    memset(&edges[ne], 0, sizeof(p521_fe)); edges[ne++].v[0] = 2; /* 2 */
    memset(&edges[ne], 0, sizeof(p521_fe)); edges[ne++].v[0] = 3; /* 3 */
    memset(&edges[ne], 0, sizeof(p521_fe)); edges[ne++].v[0] = 4; /* 4 */
    /* p - 2, p - 1, p, p + 1, p + 2 */
    for (int d = -2; d <= 2; ++d) {
        for (int i = 0; i < 8; ++i) edges[ne].v[i] = m58;
        edges[ne].v[8] = m57;
        edges[ne].v[0] = (uint64_t)((int64_t)m58 + d);
        ne++;
    }
    /* Carry wrap corner: v[0..6] = m58, v[7] = m58 + 1, v[8] = m57 */
    for (int i = 0; i < 7; ++i) edges[ne].v[i] = m58;
    edges[ne].v[7] = m58 + 1;
    edges[ne].v[8] = m57;
    ne++;
    /* Multiples of p: 2p, 7p, 8p, 16p, 63p */
    const uint64_t mults[] = {2, 7, 8, 16, 63};
    for (size_t m = 0; m < sizeof(mults) / sizeof(mults[0]); ++m) {
        for (int i = 0; i < 8; ++i) edges[ne].v[i] = mults[m] * m58;
        edges[ne].v[8] = mults[m] * m57;
        ne++;
    }
    /* All-ones, all high-bit, alternating */
    for (int i = 0; i < 9; ++i) edges[ne].v[i] = UINT64_MAX;
    ne++;
    for (int i = 0; i < 9; ++i) edges[ne].v[i] = 1ULL << 63;
    ne++;
    for (int i = 0; i < 9; ++i) edges[ne].v[i] = (i & 1) ? UINT64_MAX : 0;
    ne++;
    for (int i = 0; i < 9; ++i) edges[ne].v[i] = (i & 1) ? 0 : UINT64_MAX;
    ne++;
    for (int i = 0; i < 9; ++i) edges[ne].v[i] = 1ULL << 58;
    ne++;
    for (int i = 0; i < 9; ++i) edges[ne].v[i] = 1ULL << 57;
    ne++;
    /* Individual limb boundary injections */
    const uint64_t vals[] = {1ULL << 57, m58, 1ULL << 58, UINT64_MAX};
    for (int limb = 0; limb < 9; ++limb) {
        for (size_t k = 0; k < 4; ++k) {
            memset(&edges[ne], 0, sizeof(p521_fe));
            edges[ne].v[limb] = vals[k];
            ne++;
        }
    }

    size_t checks = 0;
    for (size_t i = 0; i < ne; ++i) {
        check_unary_field(&edges[i], p, ctx, (long)i, 1);
        checks++;
        for (size_t j = 0; j < ne; ++j) {
            check_binary_field(&edges[i], &edges[j], p, ctx, (long)(i * 1000 + j));
            checks++;
        }
        /* Also test self-aliasing mul(a, a, a). */
        p521_fe m = edges[i], s;
        p521_fe_mul(&m, &m, &m);
        p521_fe_sqr(&s, &edges[i]);
        if (!p521_fe_equal(&m, &s))
            fail("fe_mul(a, a, a) != fe_sqr(a)", (long)i);
    }

    /* from_bytes boundary checks. */
    unsigned char b[P521_FIELD_BYTES];
    p521_fe fe;
    memset(b, 0xff, sizeof(b));
    if (p521_fe_from_bytes(&fe, b)) fail("accepted 2^528 - 1", -1);
    b[0] = 0x01; /* p = 2^521 - 1 */
    if (p521_fe_from_bytes(&fe, b)) fail("accepted p", -1);
    b[65] = 0xfe; /* p - 1 */
    if (!p521_fe_from_bytes(&fe, b)) fail("rejected p - 1", -1);
    memset(b, 0, sizeof(b));
    b[0] = 0x02; /* 2^521 */
    if (p521_fe_from_bytes(&fe, b)) fail("accepted 2^521", -1);
    b[65] = 0x01; /* 2^521 + 1 */
    if (p521_fe_from_bytes(&fe, b)) fail("accepted 2^521 + 1", -1);
    b[0] = 0x80;
    if (p521_fe_from_bytes(&fe, b)) fail("accepted high bit set", -1);
    memset(b, 0, sizeof(b));
    if (!p521_fe_from_bytes(&fe, b) || !p521_fe_is_zero(&fe)) fail("rejected 0", -1);
    checks += 7;

    /* Random canonical and unreduced limb tests. */
    rng_t rng;
    rng_seed(&rng, 0x521f1e1dULL);
    for (int i = 0; i < 5000; ++i) {
        p521_fe a, c;
        if (i & 1) {
            for (int k = 0; k < 9; ++k) {
                a.v[k] = rng_u64(&rng);
                c.v[k] = rng_u64(&rng);
            }
        } else {
            for (int k = 0; k < 8; ++k) {
                a.v[k] = rng_u64(&rng) & m58;
                c.v[k] = rng_u64(&rng) & m58;
            }
            a.v[8] = rng_u64(&rng) & m57;
            c.v[8] = rng_u64(&rng) & m57;
        }
        check_binary_field(&a, &c, p, ctx, i);
        check_unary_field(&a, p, ctx, i, i < 1000);
        if (i < 500) {
            p521_fe sq, nsq;
            p521_fe_sqr(&sq, &a);
            p521_fe_neg(&nsq, &sq);
            check_unary_field(&sq, p, ctx, i, 1);
            check_unary_field(&nsq, p, ctx, i, 1);
            checks += 2;
        }
        checks += 2;
    }
    return checks;
}

/*
 * The oracle's s*G + k*P: two single-scalar multiplications and one addition, and the sum must be
 * at infinity or on the curve. Every comparison in this file goes through here, so the oracle does
 * not depend on the two-scalar form of EC_POINT_mul.
 */
static int oracle_sum(const EC_GROUP *group, EC_POINT *out, const BIGNUM *s, const EC_POINT *pub,
                      const BIGNUM *k, BN_CTX *ctx) {
    EC_POINT *sg = EC_POINT_new(group), *kp = EC_POINT_new(group);
    if (!sg || !kp)
        fail("OpenSSL allocation failed", -1);
    int ok = EC_POINT_mul(group, sg, s, NULL, NULL, ctx) == 1 &&
             EC_POINT_mul(group, kp, NULL, pub, k, ctx) == 1 &&
             EC_POINT_add(group, out, sg, kp, ctx) == 1;
    if (ok && !EC_POINT_is_at_infinity(group, out) && EC_POINT_is_on_curve(group, out, ctx) != 1)
        fail("OpenSSL oracle returned an off-curve point", -1);
    EC_POINT_free(sg); EC_POINT_free(kp);
    return ok;
}

static int openssl_schnorr_oracle(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order,
                                  const unsigned char pub_comp[P521_COMPRESSED_BYTES],
                                  const unsigned char rx_b[P521_FIELD_BYTES],
                                  const unsigned char s_b[P521_FIELD_BYTES],
                                  const unsigned char e_b[P521_FIELD_BYTES],
                                  BN_CTX *ctx) {
    int ret = 0;
    EC_POINT *pub = EC_POINT_new(group);
    EC_POINT *r = EC_POINT_new(group);
    BIGNUM *rx = BN_bin2bn(rx_b, P521_FIELD_BYTES, NULL);
    BIGNUM *s = BN_bin2bn(s_b, P521_FIELD_BYTES, NULL);
    BIGNUM *e = BN_bin2bn(e_b, P521_FIELD_BYTES, NULL);
    BIGNUM *neg_e = BN_new();
    BIGNUM *x = BN_new();
    BIGNUM *y = BN_new();
    if (!pub || !r || !rx || !s || !e || !neg_e || !x || !y)
        fail("OpenSSL allocation failed", -1);

    /* The oracle is p521_fast.h's contract, which is stricter than the p521_schnorr_core op in
     * tools/p521/p521_bench.c: fast rejects s >= n and e >= n (as BIP-340 rejects s >= n), while
     * the bench op hands s and e to EC_POINT_mul, which reduces them mod n, so it accepts s + n
     * and e + n. For canonical s, e < n the two agree; the timed inputs are canonical. */
    if ((pub_comp[0] == 0x02 || pub_comp[0] == 0x03) &&
        EC_POINT_oct2point(group, pub, pub_comp, P521_COMPRESSED_BYTES, ctx) == 1 &&
        BN_cmp(rx, p) < 0 && BN_cmp(s, order) < 0 && BN_cmp(e, order) < 0) {
        if (BN_is_zero(e))
            BN_zero(neg_e);
        else if (!BN_sub(neg_e, order, e))
            fail("BN_sub failed", -1);
        if (oracle_sum(group, r, s, pub, neg_e, ctx) &&
            !EC_POINT_is_at_infinity(group, r) &&
            EC_POINT_get_affine_coordinates(group, r, x, y, ctx) == 1 &&
            BN_cmp(x, rx) == 0 && !BN_is_odd(y)) {
            ret = 1;
        }
    }

    EC_POINT_free(pub); EC_POINT_free(r);
    BN_free(rx); BN_free(s); BN_free(e); BN_free(neg_e); BN_free(x); BN_free(y);
    return ret;
}

static void check_agree(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order,
                        const unsigned char pub_comp[P521_COMPRESSED_BYTES],
                        const unsigned char rx_b[P521_FIELD_BYTES],
                        const unsigned char s_b[P521_FIELD_BYTES],
                        const unsigned char e_b[P521_FIELD_BYTES],
                        int expected, const char *label, long idx, BN_CTX *ctx) {
    int got = p521_schnorr_verify_compressed(pub_comp, rx_b, s_b, e_b);
    int ref = openssl_schnorr_oracle(group, p, order, pub_comp, rx_b, s_b, e_b, ctx);
    if (got != ref)
        fail(label, idx);
    if (expected >= 0 && got != expected)
        fail(label, idx);
}

/*
 * Curve points with the same y and different x. For a point (x1, y) the other two x on the line
 * Y = y are the roots of X^2 + x1*X + x1^2 - 3, so x2 = (-x1 +- sqrt(12 - 3*x1^2)) / 2 when that
 * square root exists. Adding two such points is r == 0 with h != 0 in the addition formulas.
 * Returns 0 if x has no such partners.
 */
static int equal_y_partners(const EC_GROUP *group, const BIGNUM *p, const EC_POINT *pt,
                            EC_POINT *qa, EC_POINT *qb, BN_CTX *ctx) {
    int found = 0;
    BN_CTX_start(ctx);
    BIGNUM *x1 = BN_CTX_get(ctx), *y = BN_CTX_get(ctx), *t = BN_CTX_get(ctx), *sq = BN_CTX_get(ctx);
    BIGNUM *x2 = BN_CTX_get(ctx), *e519 = BN_CTX_get(ctx), *half = BN_CTX_get(ctx);
    int ok = half && BN_set_bit(e519, 519) && BN_set_bit(half, 520) && /* 2^520 = 1/2 mod p */
             EC_POINT_get_affine_coordinates(group, pt, x1, y, ctx) == 1 &&
             BN_mod_sqr(t, x1, p, ctx) && BN_mul_word(t, 3) && BN_set_word(sq, 12) &&
             BN_mod_sub(t, sq, t, p, ctx) && BN_mod_exp(sq, t, e519, p, ctx) &&
             BN_mod_sqr(x2, sq, p, ctx);
    if (!ok)
        fail("equal-y arithmetic failed", -1);
    if (BN_cmp(x2, t) == 0 && !BN_is_zero(sq)) {
        ok = BN_mod_sub(t, sq, x1, p, ctx) && BN_mod_mul(x2, t, half, p, ctx) &&
             EC_POINT_set_affine_coordinates(group, qa, x2, y, ctx) == 1 &&
             BN_mod_add(t, sq, x1, p, ctx) && BN_mod_sub(t, p, t, p, ctx) &&
             BN_mod_mul(x2, t, half, p, ctx) &&
             EC_POINT_set_affine_coordinates(group, qb, x2, y, ctx) == 1;
        if (!ok)
            fail("equal-y partner is not on the curve", -1);
        found = 1;
    }
    BN_CTX_end(ctx);
    return found;
}

static void point_to_pub(const EC_GROUP *group, const EC_POINT *pt,
                         unsigned char pub[P521_COMPRESSED_BYTES], BN_CTX *ctx) {
    if (EC_POINT_point2oct(group, pt, POINT_CONVERSION_COMPRESSED, pub, P521_COMPRESSED_BYTES, ctx) !=
        P521_COMPRESSED_BYTES)
        fail("EC_POINT_point2oct failed", -1);
}

/* k for k > 0, n + k for k < 0. */
static void small_or_negative(BIGNUM *out, const BIGNUM *order, int k) {
    int ok = k > 0 ? BN_set_word(out, (BN_ULONG)k)
                   : (BN_copy(out, order) != NULL && BN_sub_word(out, (BN_ULONG)(-k)));
    if (!ok)
        fail("small scalar setup failed", k);
}

/*
 * Invalid signatures over equal-y pairs: the key at x1, R.x at a partner's x, small s and e. None
 * verifies, so this only checks that the verifier and the oracle both reject.
 */
static size_t test_equal_y_rejects(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order, BN_CTX *ctx) {
    static const int se[][2] = {{0, 1}, {0, -1}, {0, 2}, {0, -2}, {1, 1}, {0, 3}, {2, -2}, {0, 4}, {0, -3}};
    rng_t rng;
    rng_seed(&rng, 0x521e9a1e9ULL);
    size_t checks = 0;
    int pairs = 0;
    EC_POINT *pt = EC_POINT_new(group), *q[2] = {EC_POINT_new(group), EC_POINT_new(group)};
    BIGNUM *x1 = BN_new(), *x2 = BN_new(), *sb = BN_new(), *eb = BN_new();
    if (!pt || !q[0] || !q[1] || !x1 || !x2 || !sb || !eb)
        fail("OpenSSL allocation failed", -1);
    while (pairs < 200) {
        unsigned char buf[P521_FIELD_BYTES], pub[P521_COMPRESSED_BYTES], rx[P521_FIELD_BYTES];
        unsigned char s_b[P521_FIELD_BYTES], e_b[P521_FIELD_BYTES];
        if (pairs < 20) {
            if (!BN_set_word(x1, rng_u64(&rng) % 5000))
                fail("BN_set_word failed", pairs);
        } else {
            rng_bytes(&rng, buf, sizeof(buf));
            if (!BN_bin2bn(buf, sizeof(buf), x1) || !BN_nnmod(x1, x1, p, ctx))
                fail("random x failed", pairs);
        }
        if (EC_POINT_set_compressed_coordinates(group, pt, x1, 0, ctx) != 1 ||
            !equal_y_partners(group, p, pt, q[0], q[1], ctx))
            continue;
        bn_to_66(x1, pub + 1);
        for (int side = 0; side < 2; ++side) {
            if (EC_POINT_get_affine_coordinates(group, q[side], x2, NULL, ctx) != 1)
                fail("EC_POINT_get_affine_coordinates failed", pairs);
            bn_to_66(x2, rx);
            for (int odd = 0; odd < 2; ++odd) {
                pub[0] = (unsigned char)(0x02 | odd);
                for (size_t i = 0; i < sizeof(se) / sizeof(se[0]); ++i) {
                    if (se[i][0] == 0)
                        BN_zero(sb);
                    else
                        small_or_negative(sb, order, se[i][0]);
                    small_or_negative(eb, order, se[i][1]);
                    bn_to_66(sb, s_b);
                    bn_to_66(eb, e_b);
                    check_agree(group, p, order, pub, rx, s_b, e_b, 0, "equal-y pair", pairs, ctx);
                    checks++;
                }
            }
        }
        pairs++;
    }
    EC_POINT_free(pt); EC_POINT_free(q[0]); EC_POINT_free(q[1]);
    BN_free(x1); BN_free(x2); BN_free(sb); BN_free(eb);
    return checks;
}

/* Checks the valid signature (R = s*G - e*key, s, e) for an arbitrary key. Returns 0 without a
 * check when that R is at infinity or has odd y. */
static size_t check_valid_for_key(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order,
                                  const EC_POINT *key, const BIGNUM *s, const BIGNUM *e, long idx, BN_CTX *ctx) {
    unsigned char pub[P521_COMPRESSED_BYTES], rx[P521_FIELD_BYTES], s_b[P521_FIELD_BYTES], e_b[P521_FIELD_BYTES];
    size_t checked = 0;
    EC_POINT *r = EC_POINT_new(group);
    BIGNUM *neg_e = BN_new(), *x = BN_new(), *y = BN_new();
    if (!r || !neg_e || !x || !y || !BN_mod_sub(neg_e, order, e, order, ctx) ||
        !oracle_sum(group, r, s, key, neg_e, ctx))
        fail("equal-y signature setup failed", idx);
    if (!EC_POINT_is_at_infinity(group, r)) {
        if (EC_POINT_get_affine_coordinates(group, r, x, y, ctx) != 1)
            fail("EC_POINT_get_affine_coordinates failed", idx);
        if (!BN_is_odd(y)) {
            point_to_pub(group, key, pub, ctx);
            bn_to_66(x, rx);
            bn_to_66(s, s_b);
            bn_to_66(e, e_b);
            check_agree(group, p, order, pub, rx, s_b, e_b, 1, "valid signature over an equal-y pair", idx, ctx);
            checked = 1;
        }
    }
    EC_POINT_free(r);
    BN_free(neg_e); BN_free(x); BN_free(y);
    return checked;
}

/*
 * Valid signatures whose verification adds two points with equal y. With small s and e the
 * verifier's partial sums are small multiples of G, the key and R, so the pair can be planted:
 *   A. the key is +- a partner of j*G, for j = s and j = s/2;
 *   B. R is a partner of +-s*G, and the key is (s*G - R) / e;
 *   C. the key and R are the two partners of -s*G (e = 1), or the key is minus a partner (e = n - 1).
 * Every case here must verify, so a wrong sum in such an addition fails the test. Which cases reach
 * an equal-y addition depends on the order the verifier adds its terms; main() checks the count.
 */
static size_t test_equal_y_valid(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order, BN_CTX *ctx) {
    static const int es[] = {1, -1, 2, -2, 3, -3};
    size_t checks = 0;
    long idx = 0;
    EC_POINT *base = EC_POINT_new(group), *key = EC_POINT_new(group), *tmp = EC_POINT_new(group);
    EC_POINT *q[2] = {EC_POINT_new(group), EC_POINT_new(group)};
    BIGNUM *s = BN_new(), *e = BN_new(), *j = BN_new(), *y = BN_new();
    if (!base || !key || !tmp || !q[0] || !q[1] || !s || !e || !j || !y)
        fail("OpenSSL allocation failed", -1);
    for (int sv = 1; sv <= 128; ++sv) {
        for (int sneg = 0; sneg < 2; ++sneg, ++idx) {
            small_or_negative(s, order, sneg ? -sv : sv);

            for (int halve = 0; halve < 2; ++halve) { /* A */
                if (halve && (sv & 1))
                    continue;
                if (!BN_set_word(j, (BN_ULONG)(halve ? sv / 2 : sv)) ||
                    EC_POINT_mul(group, base, j, NULL, NULL, ctx) != 1)
                    fail("EC_POINT_mul failed", idx);
                if (!equal_y_partners(group, p, base, q[0], q[1], ctx))
                    continue;
                for (int side = 0; side < 2; ++side)
                    for (int neg = 0; neg < 2; ++neg) {
                        if (!EC_POINT_copy(key, q[side]) || (neg && EC_POINT_invert(group, key, ctx) != 1))
                            fail("EC_POINT_copy failed", idx);
                        for (size_t i = 0; i < sizeof(es) / sizeof(es[0]); ++i) {
                            small_or_negative(e, order, es[i]);
                            checks += check_valid_for_key(group, p, order, key, s, e, idx, ctx);
                        }
                    }
            }

            /* B: of s*G and -s*G, the one with even y has partners that can serve as R. */
            if (EC_POINT_mul(group, base, s, NULL, NULL, ctx) != 1 ||
                EC_POINT_get_affine_coordinates(group, base, NULL, y, ctx) != 1 ||
                (BN_is_odd(y) && EC_POINT_invert(group, base, ctx) != 1))
                fail("EC_POINT_mul failed", idx);
            if (equal_y_partners(group, p, base, q[0], q[1], ctx)) {
                for (int side = 0; side < 2; ++side)
                    for (size_t i = 0; i < 4; ++i) {
                        small_or_negative(e, order, es[i]);
                        /* key = (s*G - R) / e */
                        if (!EC_POINT_copy(tmp, q[side]) || EC_POINT_invert(group, tmp, ctx) != 1 ||
                            EC_POINT_mul(group, key, s, NULL, NULL, ctx) != 1 ||
                            EC_POINT_add(group, tmp, key, tmp, ctx) != 1 ||
                            !BN_mod_inverse(j, e, order, ctx) ||
                            EC_POINT_mul(group, key, NULL, tmp, j, ctx) != 1)
                            fail("equal-y key construction failed", idx);
                        if (!EC_POINT_is_at_infinity(group, key))
                            checks += check_valid_for_key(group, p, order, key, s, e, idx, ctx);
                    }
            }

            /* C: the partners of -s*G sum to s*G. */
            if (EC_POINT_mul(group, base, s, NULL, NULL, ctx) != 1 || EC_POINT_invert(group, base, ctx) != 1)
                fail("EC_POINT_mul failed", idx);
            if (equal_y_partners(group, p, base, q[0], q[1], ctx)) {
                for (int side = 0; side < 2; ++side) {
                    small_or_negative(e, order, 1);
                    checks += check_valid_for_key(group, p, order, q[side], s, e, idx, ctx);
                    small_or_negative(e, order, -1);
                    if (!EC_POINT_copy(key, q[side]) || EC_POINT_invert(group, key, ctx) != 1)
                        fail("EC_POINT_copy failed", idx);
                    checks += check_valid_for_key(group, p, order, key, s, e, idx, ctx);
                }
            }
        }
    }
    EC_POINT_free(base); EC_POINT_free(key); EC_POINT_free(tmp); EC_POINT_free(q[0]); EC_POINT_free(q[1]);
    BN_free(s); BN_free(e); BN_free(j); BN_free(y);
    return checks;
}

static size_t test_parse_compressed(const EC_GROUP *group, BN_CTX *ctx) {
    size_t checks = 0;
    unsigned char enc[P521_COMPRESSED_BYTES];
    EC_POINT *pt = EC_POINT_new(group);
    BIGNUM *bx = BN_new(), *by = BN_new();
    p521_ge got;

    const unsigned char bad_prefix[] = {0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xff};
    for (size_t i = 0; i < sizeof(bad_prefix); ++i) {
        memset(enc, 0, sizeof(enc));
        enc[0] = bad_prefix[i];
        if (p521_parse_compressed(&got, enc))
            fail("parse_compressed accepted bad prefix", (long)i);
        checks++;
    }
    /* x >= p encodings */
    for (unsigned char pfx = 0x02; pfx <= 0x03; ++pfx) {
        memset(enc, 0xff, sizeof(enc)); enc[0] = pfx;
        if (p521_parse_compressed(&got, enc)) fail("parse_compressed accepted 2^528-1", pfx);
        enc[1] = 0x01; /* p */
        if (p521_parse_compressed(&got, enc)) fail("parse_compressed accepted p", pfx);
        memset(enc, 0, sizeof(enc)); enc[0] = pfx; enc[1] = 0x02; /* 2^521 */
        if (p521_parse_compressed(&got, enc)) fail("parse_compressed accepted 2^521", pfx);
        checks += 3;
    }
    rng_t rng;
    rng_seed(&rng, 0x521dec0deULL);
    for (int i = 0; i < 564; ++i) {
        memset(enc, 0, sizeof(enc));
        if (i < 64) {
            enc[66] = (unsigned char)i;
        } else {
            rng_bytes(&rng, enc + 1, P521_FIELD_BYTES);
            enc[1] &= 0x01;
        }
        for (unsigned char pfx = 0x02; pfx <= 0x03; ++pfx) {
            enc[0] = pfx;
            int ok_fast = p521_parse_compressed(&got, enc);
            int ok_ref = (EC_POINT_oct2point(group, pt, enc, sizeof(enc), ctx) == 1);
            if (ok_fast != ok_ref)
                fail("parse_compressed disagrees with OpenSSL", i);
            if (ok_fast) {
                EC_POINT_get_affine_coordinates(group, pt, bx, by, ctx);
                check_fe_eq_bn(&got.x, bx, "parse_compressed x mismatch", i);
                check_fe_eq_bn(&got.y, by, "parse_compressed y mismatch", i);
            }
            checks++;
        }
    }
    EC_POINT_free(pt); BN_free(bx); BN_free(by);
    return checks;
}

static void pattern_scalar(BIGNUM *out, const BIGNUM *order, BN_CTX *ctx, int mul, int add) {
    unsigned char buf[P521_FIELD_BYTES];
    for (int i = 0; i < P521_FIELD_BYTES; ++i)
        buf[i] = (unsigned char)(i * mul + add);
    if (!BN_bin2bn(buf, P521_FIELD_BYTES, out) || !BN_nnmod(out, out, order, ctx) || BN_is_zero(out))
        fail("pattern_scalar failed", -1);
}

static void test_bench_vector(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order, BN_CTX *ctx) {
    static const unsigned char want_pub[P521_COMPRESSED_BYTES] = {
        0x03, 0x00, 0xf0, 0x56, 0x66, 0x02, 0x5b, 0xa4, 0xbe, 0x97, 0x4d, 0x13, 0x01, 0xda, 0x36, 0x14,
        0x0f, 0x7d, 0x2a, 0x34, 0x10, 0xa4, 0xe2, 0x60, 0xf3, 0x8f, 0xde, 0xee, 0x30, 0xd3, 0xe4, 0x0b,
        0xa5, 0xa0, 0xe7, 0x84, 0xf3, 0x82, 0x07, 0x21, 0xae, 0x5c, 0x44, 0x86, 0xcd, 0x71, 0x09, 0x49,
        0x50, 0xd7, 0x64, 0xce, 0xd1, 0x39, 0x94, 0x54, 0x8a, 0xfb, 0xec, 0x9b, 0x1f, 0x31, 0x23, 0x3b,
        0xa7, 0x6a, 0x61
    };
    static const unsigned char want_rx[P521_FIELD_BYTES] = {
        0x00, 0x05, 0x17, 0x12, 0xa7, 0x11, 0xf9, 0xfe, 0xff, 0x36, 0xdf, 0xb1, 0x3b, 0xd0, 0xa2, 0x30,
        0x97, 0x77, 0xed, 0x50, 0xe0, 0x44, 0x35, 0x0c, 0x36, 0xa1, 0xff, 0xa2, 0xbc, 0x62, 0x89, 0xed,
        0xa1, 0xd9, 0xc8, 0xb3, 0xde, 0xaf, 0x0a, 0x19, 0x68, 0x4b, 0x3e, 0x73, 0x18, 0x83, 0xb4, 0xaf,
        0xab, 0xb5, 0x3d, 0xd7, 0x7a, 0xe9, 0x93, 0x46, 0x77, 0xfd, 0x4a, 0x48, 0x1e, 0x26, 0x76, 0xd3,
        0xf9, 0x73
    };
    static const unsigned char want_s[P521_FIELD_BYTES] = {
        0x00, 0x01, 0x07, 0xf8, 0x28, 0x2b, 0x82, 0x2f, 0x0f, 0x3e, 0x92, 0x97, 0xe9, 0x0c, 0xc2, 0x36,
        0xbb, 0x8c, 0x51, 0x8a, 0x6e, 0x23, 0x19, 0x46, 0x08, 0xd2, 0xab, 0x83, 0xcc, 0x0b, 0x1d, 0x07,
        0x98, 0x8c, 0xe3, 0xff, 0x32, 0x87, 0xb5, 0xb9, 0xeb, 0xd3, 0x08, 0xb4, 0x80, 0x24, 0x6c, 0x1d,
        0x7b, 0x99, 0xfd, 0x85, 0x2f, 0xe6, 0x35, 0x5e, 0xd6, 0xfd, 0xd9, 0xec, 0x43, 0x46, 0x71, 0x16,
        0x72, 0x2b
    };
    static const unsigned char want_e[P521_FIELD_BYTES] = {
        0x01, 0x30, 0x4f, 0x6e, 0x8d, 0xac, 0xcb, 0xea, 0x09, 0x28, 0x47, 0x66, 0x85, 0xa4, 0xc3, 0xe2,
        0x01, 0x20, 0x3f, 0x5e, 0x7d, 0x9c, 0xbb, 0xda, 0xf9, 0x18, 0x37, 0x56, 0x75, 0x94, 0xb3, 0xd2,
        0xf1, 0x3d, 0xa3, 0x1a, 0x31, 0x6e, 0xb2, 0x4e, 0x35, 0xac, 0x28, 0xe6, 0x5b, 0x3c, 0xeb, 0x75,
        0xb2, 0x7e, 0x41, 0x90, 0x0f, 0xb8, 0x4e, 0xd8, 0x9c, 0x82, 0x3b, 0xb8, 0x9c, 0x80, 0x09, 0xef,
        0xb1, 0xa8
    };
    BIGNUM *d = BN_new(), *k = BN_new(), *e = BN_new(), *s = BN_new(), *rx = BN_new(), *ry = BN_new();
    EC_POINT *pub = EC_POINT_new(group), *r = EC_POINT_new(group);
    unsigned char pub_b[P521_COMPRESSED_BYTES], rx_b[P521_FIELD_BYTES], s_b[P521_FIELD_BYTES], e_b[P521_FIELD_BYTES];

    pattern_scalar(d, order, ctx, 13, 7);
    pattern_scalar(k, order, ctx, 29, 3);
    pattern_scalar(e, order, ctx, 31, 17);
    EC_POINT_mul(group, pub, d, NULL, NULL, ctx);
    EC_POINT_point2oct(group, pub, POINT_CONVERSION_COMPRESSED, pub_b, sizeof(pub_b), ctx);
    EC_POINT_mul(group, r, k, NULL, NULL, ctx);
    EC_POINT_get_affine_coordinates(group, r, rx, ry, ctx);
    if (BN_is_odd(ry))
        BN_sub(k, order, k);
    BN_mod_mul(s, e, d, order, ctx);
    BN_mod_add(s, s, k, order, ctx);
    bn_to_66(rx, rx_b); bn_to_66(s, s_b); bn_to_66(e, e_b);

    if (memcmp(pub_b, want_pub, sizeof(pub_b)) != 0 ||
        memcmp(rx_b, want_rx, sizeof(rx_b)) != 0 ||
        memcmp(s_b, want_s, sizeof(s_b)) != 0 ||
        memcmp(e_b, want_e, sizeof(e_b)) != 0)
        fail("bench vector disagrees with p521_bench.c formula", -1);
    check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "bench vector verify", -1, ctx);

    /* Flip every single bit of s, rx, e, and pub_comp. */
    for (int bit = 0; bit < P521_FIELD_BYTES * 8; ++bit) {
        unsigned char ms[P521_FIELD_BYTES], mrx[P521_FIELD_BYTES], me[P521_FIELD_BYTES];
        memcpy(ms, s_b, sizeof(ms)); ms[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, pub_b, rx_b, ms, e_b, 0, "all-bits s flip", bit, ctx);
        memcpy(mrx, rx_b, sizeof(mrx)); mrx[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, pub_b, mrx, s_b, e_b, 0, "all-bits rx flip", bit, ctx);
        memcpy(me, e_b, sizeof(me)); me[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, pub_b, rx_b, s_b, me, 0, "all-bits e flip", bit, ctx);
    }
    for (int bit = 0; bit < P521_COMPRESSED_BYTES * 8; ++bit) {
        unsigned char mp[P521_COMPRESSED_BYTES];
        memcpy(mp, pub_b, sizeof(mp)); mp[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, mp, rx_b, s_b, e_b, 0, "all-bits pub flip", bit, ctx);
    }

    BN_free(d); BN_free(k); BN_free(e); BN_free(s); BN_free(rx); BN_free(ry);
    EC_POINT_free(pub); EC_POINT_free(r);
}

static void rand_scalar_nz(rng_t *rng, BIGNUM *out, const BIGNUM *order) {
    unsigned char buf[P521_FIELD_BYTES];
    do {
        rng_bytes(rng, buf, sizeof(buf));
        buf[0] &= 0x01;
        BN_bin2bn(buf, P521_FIELD_BYTES, out);
    } while (BN_is_zero(out) || BN_cmp(out, order) >= 0);
}

static void sign_case(const EC_GROUP *group, const BIGNUM *order,
                      const BIGNUM *d, const BIGNUM *k_in, const BIGNUM *e, int force_odd_y,
                      unsigned char pub_b[P521_COMPRESSED_BYTES],
                      unsigned char rx_b[P521_FIELD_BYTES],
                      unsigned char s_b[P521_FIELD_BYTES],
                      unsigned char e_b[P521_FIELD_BYTES],
                      BN_CTX *ctx) {
    EC_POINT *pub = EC_POINT_new(group), *r = EC_POINT_new(group);
    BIGNUM *k = BN_dup(k_in), *s = BN_new(), *rx = BN_new(), *ry = BN_new();
    EC_POINT_mul(group, pub, d, NULL, NULL, ctx);
    EC_POINT_point2oct(group, pub, POINT_CONVERSION_COMPRESSED, pub_b, P521_COMPRESSED_BYTES, ctx);
    EC_POINT_mul(group, r, k, NULL, NULL, ctx);
    EC_POINT_get_affine_coordinates(group, r, rx, ry, ctx);
    if ((BN_is_odd(ry) != 0) != (force_odd_y != 0))
        BN_sub(k, order, k);
    BN_mod_mul(s, e, d, order, ctx);
    BN_mod_add(s, s, k, order, ctx);
    bn_to_66(rx, rx_b); bn_to_66(s, s_b); bn_to_66(e, e_b);
    EC_POINT_free(pub); EC_POINT_free(r);
    BN_free(k); BN_free(s); BN_free(rx); BN_free(ry);
}

static size_t test_edge_signatures(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order, BN_CTX *ctx) {
    size_t checks = 0;
    rng_t rng;
    rng_seed(&rng, 0x521ed9eULL);
    BIGNUM *d = BN_new(), *k = BN_new(), *e = BN_new(), *s = BN_new(), *tmp = BN_new();
    unsigned char pub_b[P521_COMPRESSED_BYTES], rx_b[P521_FIELD_BYTES], s_b[P521_FIELD_BYTES], e_b[P521_FIELD_BYTES];
    unsigned char zero[P521_FIELD_BYTES];
    memset(zero, 0, sizeof(zero));

    /* Odd-y nonce points (200 cases). */
    for (int i = 0; i < 200; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, k, order);
        rand_scalar_nz(&rng, e, order);
        sign_case(group, order, d, k, e, 1, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "odd-y R accepted", i, ctx);
        checks++;
    }

    /* s >= n, e >= n, rx >= p. */
    rand_scalar_nz(&rng, d, order);
    rand_scalar_nz(&rng, k, order);
    rand_scalar_nz(&rng, e, order);
    sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
    BIGNUM *bad_vals[6];
    for (int i = 0; i < 6; ++i) bad_vals[i] = BN_new();
    BN_copy(bad_vals[0], order);
    BN_copy(bad_vals[1], order); BN_add_word(bad_vals[1], 1);
    BN_copy(bad_vals[2], p);
    BN_copy(bad_vals[3], p); BN_add_word(bad_vals[3], 1);
    BN_one(bad_vals[4]); BN_lshift(bad_vals[4], bad_vals[4], 521);
    unsigned char allff[P521_FIELD_BYTES];
    memset(allff, 0xff, sizeof(allff));
    BN_bin2bn(allff, P521_FIELD_BYTES, bad_vals[5]);
    for (int i = 0; i < 6; ++i) {
        unsigned char bb[P521_FIELD_BYTES];
        bn_to_66(bad_vals[i], bb);
        check_agree(group, p, order, pub_b, rx_b, bb, e_b, 0, "s >= n accepted", i, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, bb, 0, "e >= n accepted", i, ctx);
        if (i >= 2) {
            check_agree(group, p, order, pub_b, bb, s_b, e_b, 0, "rx >= p accepted", i, ctx);
            checks++;
        }
        checks += 2;
    }
    /* s_valid + n when it fits in 66 bytes. */
    BN_bin2bn(s_b, P521_FIELD_BYTES, tmp);
    BN_add(tmp, tmp, order);
    unsigned char splus[P521_FIELD_BYTES];
    bn_to_66(tmp, splus);
    check_agree(group, p, order, pub_b, rx_b, splus, e_b, 0, "s + n accepted", -1, ctx);
    checks++;
    for (int i = 0; i < 6; ++i) BN_free(bad_vals[i]);

    /* Off-curve raw p521_ge passed to p521_schnorr_core_verify. */
    p521_ge pub_ge, bad_ge;
    if (!p521_parse_compressed(&pub_ge, pub_b)) fail("parse valid pub failed", -1);
    memset(&bad_ge, 0, sizeof(bad_ge));
    if (p521_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (0, 0)", -1);
    bad_ge.y.v[0] = 1;
    if (p521_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (0, 1)", -1);
    bad_ge = pub_ge; bad_ge.y.v[0] ^= 1;
    if (p521_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (Px, Py^1)", -1);
    bad_ge = pub_ge; bad_ge.x.v[0] ^= 1;
    if (p521_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (Px^1, Py)", -1);
    for (int i = 0; i < 9; ++i) bad_ge.x.v[i] = bad_ge.y.v[i] = UINT64_MAX;
    if (p521_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted all-ones pub", -1);
    checks += 5;

    /* Point at infinity: s=0, e=0 and s = e*d mod n. */
    check_agree(group, p, order, pub_b, rx_b, zero, zero, 0, "s=0 e=0 accepted", 0, ctx);
    check_agree(group, p, order, pub_b, zero, zero, zero, 0, "s=0 e=0 rx=0 accepted", 1, ctx);
    checks += 2;
    for (int i = 0; i < 50; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, e, order);
        BN_mod_mul(s, e, d, order, ctx);
        EC_POINT *pub = EC_POINT_new(group);
        EC_POINT_mul(group, pub, d, NULL, NULL, ctx);
        EC_POINT_point2oct(group, pub, POINT_CONVERSION_COMPRESSED, pub_b, sizeof(pub_b), ctx);
        EC_POINT_free(pub);
        bn_to_66(s, s_b); bn_to_66(e, e_b);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "s*G - e*P = inf accepted", i, ctx);
        checks++;
    }

    /* e = 0 edge cases (valid even-y, odd-y, mismatched rx). */
    BN_zero(e);
    for (int i = 0; i < 50; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, k, order);
        sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "valid e=0 rejected", i, ctx);
        rx_b[65] ^= 1;
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "bad rx e=0 accepted", i, ctx);
        sign_case(group, order, d, k, e, 1, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "odd-y e=0 accepted", i, ctx);
        checks += 3;
    }

    /* s = 0 edge cases (valid even-y R = -e*P, odd-y, mismatched rx). */
    EC_POINT *pub = EC_POINT_new(group), *r = EC_POINT_new(group);
    BIGNUM *rx = BN_new(), *ry = BN_new(), *nege = BN_new();
    for (int i = 0; i < 50; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, e, order);
        BN_sub(nege, order, e);
        EC_POINT_mul(group, pub, d, NULL, NULL, ctx);
        EC_POINT_mul(group, r, NULL, pub, nege, ctx);
        EC_POINT_get_affine_coordinates(group, r, rx, ry, ctx);
        if (BN_is_odd(ry)) {
            BN_copy(tmp, e); BN_copy(e, nege); BN_copy(nege, tmp);
        }
        EC_POINT_point2oct(group, pub, POINT_CONVERSION_COMPRESSED, pub_b, sizeof(pub_b), ctx);
        bn_to_66(rx, rx_b); bn_to_66(e, e_b);
        check_agree(group, p, order, pub_b, rx_b, zero, e_b, 1, "valid s=0 rejected", i, ctx);
        bn_to_66(nege, e_b);
        check_agree(group, p, order, pub_b, rx_b, zero, e_b, 0, "odd-y s=0 accepted", i, ctx);
        rx_b[65] ^= 1;
        check_agree(group, p, order, pub_b, rx_b, zero, e_b, 0, "bad rx s=0 accepted", i, ctx);
        checks += 3;
    }
    EC_POINT_free(pub); EC_POINT_free(r); BN_free(rx); BN_free(ry); BN_free(nege);

    /* Extreme scalars e (small, near n, near 2^260..2^261, Fibonacci) and small d. */
    BIGNUM *special[120];
    int ns = 0;
    const uint64_t smalls[] = {1, 2, 3, 4, 5, 7, 15, 16, 17, 31, 32, 63, 64, 255, 256};
    for (size_t i = 0; i < sizeof(smalls) / sizeof(smalls[0]); ++i) {
        special[ns] = BN_new(); BN_set_word(special[ns++], smalls[i]);
        special[ns] = BN_dup(order); BN_sub_word(special[ns++], smalls[i]);
    }
    const int shifts[] = {258, 259, 260, 261, 262, 519, 520};
    for (size_t i = 0; i < sizeof(shifts) / sizeof(shifts[0]); ++i) {
        for (int off = -1; off <= 1; ++off) {
            BIGNUM *v = BN_new();
            BN_one(v); BN_lshift(v, v, shifts[i]);
            if (off < 0) BN_sub_word(v, 1);
            if (off > 0) BN_add_word(v, 1);
            if (BN_cmp(v, order) < 0) special[ns++] = v; else BN_free(v);
        }
    }
    /* High Fibonacci numbers below n (long Euclidean quotient chains). */
    BIGNUM *f0 = BN_new(), *f1 = BN_new(), *f2 = BN_new();
    BN_one(f0); BN_set_word(f1, 2);
    int step = 0;
    while (ns < 115) {
        BN_add(f2, f0, f1);
        if (BN_cmp(f2, order) >= 0) break;
        if (step % 20 == 0 || BN_num_bits(f2) >= 515)
            special[ns++] = BN_dup(f2);
        BN_copy(f0, f1); BN_copy(f1, f2);
        step++;
    }
    BN_free(f0); BN_free(f1); BN_free(f2);

    for (int i = 0; i < ns; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, k, order);
        sign_case(group, order, d, k, special[i], 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "special e valid", i, ctx);
        s_b[65] ^= 1;
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "special e mutated", i, ctx);
        /* Also pair small d and small k = 1..17 to exercise doubling/cancel paths. */
        BN_set_word(d, (BN_ULONG)((i % 17) + 1));
        BN_set_word(k, (BN_ULONG)(((i * 3) % 17) + 1));
        sign_case(group, order, d, k, special[i], 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "small d/k special e valid", i, ctx);
        checks += 3;
        BN_free(special[i]);
    }

    BN_free(d); BN_free(k); BN_free(e); BN_free(s); BN_free(tmp);
    return checks;
}

#define N_SMALL_SCALARS 67 /* 0..33 and n-33..n-1 */

static void small_scalar_bn(BIGNUM *out, const BIGNUM *order, int idx) {
    if (idx <= 33) {
        BN_set_word(out, (BN_ULONG)idx);
    } else {
        BN_copy(out, order);
        BN_sub_word(out, (BN_ULONG)(idx - 33));
    }
}

typedef struct {
    unsigned char pub_b[N_SMALL_SCALARS][P521_COMPRESSED_BYTES];
    unsigned char r_g_rx[34][P521_FIELD_BYTES];
    unsigned char r_g_k[34][P521_FIELD_BYTES];
    unsigned char r_g2_rx[17][P521_FIELD_BYTES];
    unsigned char r_g2_k[17][P521_FIELD_BYTES];
} small_grid_tables;

typedef struct {
    int tid;
    int d_begin;
    int d_end;
    const small_grid_tables *tab;
    size_t checks;
} grid_worker_arg;

static void *small_grid_worker(void *vp) {
    grid_worker_arg *arg = (grid_worker_arg *)vp;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new(), *order = BN_new();
    if (!group || !ctx || !p || !a || !b || !order ||
        !EC_GROUP_get_curve(group, p, a, b, ctx) ||
        !EC_GROUP_get_order(group, order, ctx))
        fail("grid worker OpenSSL init failed", arg->tid);
    EC_GROUP_precompute_mult(group, ctx);

    BIGNUM *small_bn[N_SMALL_SCALARS];
    for (int i = 0; i < N_SMALL_SCALARS; ++i) {
        small_bn[i] = BN_new();
        small_scalar_bn(small_bn[i], order, i);
    }
    BIGNUM *rg_k[34], *rg2_k[17];
    for (int j = 1; j <= 33; ++j)
        rg_k[j] = BN_bin2bn(arg->tab->r_g_k[j], P521_FIELD_BYTES, NULL);
    for (int j = 1; j <= 16; ++j)
        rg2_k[j] = BN_bin2bn(arg->tab->r_g2_k[j], P521_FIELD_BYTES, NULL);

    BIGNUM *s = BN_new(), *s_off = BN_new(), *k_p = BN_new(), *rx = BN_new(), *ry = BN_new();
    BIGNUM *two261 = BN_new();
    BN_one(two261);
    BN_lshift(two261, two261, 261);
    EC_POINT *pt = EC_POINT_new(group);
    unsigned char s_b[P521_FIELD_BYTES], e_b[P521_FIELD_BYTES], rx_b[P521_FIELD_BYTES];
    size_t checks = 0;

    /* Grid over all d in {1..33, n-33..n-1} and e in {0..33, n-33..n-1}. */
    for (int di = arg->d_begin; di < arg->d_end; ++di) {
        const unsigned char *pub_b = arg->tab->pub_b[di];
        for (int ei = 0; ei < N_SMALL_SCALARS; ++ei) {
            int j = ((di * 7 + ei * 5) % 33) + 1;
            bn_to_66(small_bn[ei], e_b);

            /* Valid signature with R = +-j*G. */
            BN_mod_mul(s, small_bn[ei], small_bn[di], order, ctx);
            BN_mod_add(s, s, rg_k[j], order, ctx);
            bn_to_66(s, s_b);
            check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, 1,
                        "grid valid small d/e/R=+-j*G", di * 1000 + ei, ctx);

            /* Offset s = (e*d + k + off) mod n across offsets in 0..33 and n-33..n-1. */
            int off_i = (di * 11 + ei * 13) % N_SMALL_SCALARS;
            BN_mod_add(s_off, s, small_bn[off_i], order, ctx);
            bn_to_66(s_off, s_b);
            check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, -1,
                        "grid offset s small d/e", di * 1000 + ei, ctx);

            /* Direct small s in 0..33 and n-33..n-1. */
            int s_i = (di * 3 + ei * 17) % N_SMALL_SCALARS;
            bn_to_66(small_bn[s_i], s_b);
            check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, -1,
                        "grid direct small s/d/e", di * 1000 + ei, ctx);
            checks += 3;

            /* For even e, s = e*d +- 2*k hits h == 0 (both r == 0 and r != 0) at bit 0. */
            if ((ei <= 33 && (ei & 1) == 0) || (ei > 33 && ((ei - 33) & 1) == 0)) {
                BN_mod_add(s_off, s, rg_k[j], order, ctx); /* e*d + 2*k */
                bn_to_66(s_off, s_b);
                check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, -1,
                            "grid e*d + 2k", di * 1000 + ei, ctx);
                BN_mod_sub(s_off, s, rg_k[j], order, ctx); /* e*d */
                BN_mod_sub(s_off, s_off, rg_k[j], order, ctx); /* e*d - k */
                BN_mod_sub(s_off, s_off, rg_k[j], order, ctx); /* e*d - 2*k */
                bn_to_66(s_off, s_b);
                check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, -1,
                            "grid e*d - 2k", di * 1000 + ei, ctx);
                checks += 2;
            }
        }

        /* Mid-loop h == 0 (A == +-B) and d == 0 (2*A + B == O) at bit t with trailing lower bits. */
        if (di <= 33) {
            BIGNUM *e_mid = BN_new(), *k_mid = BN_new(), *s_hi = BN_new();
            for (int t = 1; t <= 12; ++t) {
                int s_lo = ((di * 5 + t * 3) & 15) + 1;
                int e_lo = ((di * 3 + t * 7) & 7) + 1;
                if (t <= 4) { s_lo = 1; e_lo = 0; }
                int j = ((di + t) % 33) + 1;

                if (di & 1) {
                    /* Odd d: built so that acc = +-P at bit t+1 and w_s0[t] = d then adds +P. A review
                     * with counters found that these 408 cases do NOT reach the fused double-and-add
                     * fallbacks (the half-size decomposition changes the scalars the loop sees). They
                     * stay as ordinary edge cases; the fallback hits come from the e*d +- 2k block. */
                    BN_set_word(s_hi, (BN_ULONG)di);
                    BN_lshift(s_hi, s_hi, t);
                    BN_add_word(s_hi, (BN_ULONG)s_lo);

                    /* e > 0: acc = -P, B = +P -> h == 0, r != 0. */
                    BN_one(e_mid);
                    BN_lshift(e_mid, e_mid, t + 1);
                    BN_add_word(e_mid, (BN_ULONG)e_lo);
                    bn_to_66(s_hi, s_b);
                    bn_to_66(e_mid, e_b);
                    check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, -1,
                                "mid-loop h=0 r!=0", di * 100 + t, ctx);

                    /* e near n: acc = +P, B = +P -> h == 0, r == 0. */
                    BN_sub(e_mid, order, e_mid);
                    bn_to_66(e_mid, e_b);
                    check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, -1,
                                "mid-loop h=0 r==0", di * 100 + t, ctx);
                    checks += 2;
                } else {
                    /* Even d = 2*m: acc = m*G at bit t+1, B = -P = -2*m*G at bit t -> d == 0 mid-loop. */
                    int m = di >> 1;
                    BN_set_word(s_hi, (BN_ULONG)m);
                    BN_lshift(s_hi, s_hi, t + 1);
                    BN_add_word(s_hi, (BN_ULONG)s_lo);
                    BN_one(e_mid);
                    BN_lshift(e_mid, e_mid, t);
                    BN_add_word(e_mid, (BN_ULONG)e_lo);

                    /* Valid signature where s*G - e*P = (s_lo - e_lo*d)*G after mid-loop inf reset. */
                    BN_mod_mul(k_mid, e_mid, small_bn[di], order, ctx);
                    BN_mod_sub(k_mid, s_hi, k_mid, order, ctx);
                    if (!BN_is_zero(k_mid)) {
                        EC_POINT_mul(group, pt, k_mid, NULL, NULL, ctx);
                        EC_POINT_get_affine_coordinates(group, pt, rx, ry, ctx);
                        bn_to_66(rx, rx_b);
                        bn_to_66(s_hi, s_b);
                        bn_to_66(e_mid, e_b);
                        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, BN_is_odd(ry) ? 0 : 1,
                                    "mid-loop d=0 valid/odd-y", di * 100 + t, ctx);
                        checks++;
                    }
                    /* Also mismatched rx. */
                    bn_to_66(s_hi, s_b);
                    bn_to_66(e_mid, e_b);
                    check_agree(group, p, order, pub_b, arg->tab->r_g_rx[j], s_b, e_b, -1,
                                "mid-loop d=0 general", di * 100 + t, ctx);
                    checks++;
                }
            }
            BN_free(e_mid); BN_free(k_mid); BN_free(s_hi);
        }

        /* Dense R = +-m*P and R = +-m*2^261*G collisions for small keys. */
        int dense_d = (di <= 16) || (di >= 34 && di <= 49);
        if (dense_d) {
            static const int e_sel[] = {0, 1, 2, 3, 4, 5, 7, 8, 16, 33, 34, 35, 36, 37, 41, 66};
            for (int m = 1; m <= 8; ++m) {
                BN_copy(k_p, small_bn[di]);
                BN_mul_word(k_p, (BN_ULONG)m);
                BN_nnmod(k_p, k_p, order, ctx);
                EC_POINT_mul(group, pt, k_p, NULL, NULL, ctx);
                EC_POINT_get_affine_coordinates(group, pt, rx, ry, ctx);
                if (BN_is_odd(ry))
                    BN_sub(k_p, order, k_p);
                bn_to_66(rx, rx_b);
                for (size_t k_idx = 0; k_idx < sizeof(e_sel) / sizeof(e_sel[0]); ++k_idx) {
                    int ei = e_sel[k_idx];
                    bn_to_66(small_bn[ei], e_b);
                    BN_mod_mul(s, small_bn[ei], small_bn[di], order, ctx);
                    BN_mod_add(s, s, k_p, order, ctx);
                    bn_to_66(s, s_b);
                    check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1,
                                "grid R=+-m*P valid", (di * 100 + m) * 100 + ei, ctx);
                    /* Flip nonce sign (odd-y R) or offset s to exercise cancellations. */
                    BN_mod_sub(s_off, s, k_p, order, ctx);
                    BN_mod_sub(s_off, s_off, k_p, order, ctx);
                    bn_to_66(s_off, s_b);
                    check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0,
                                "grid R=+-m*P odd-y", (di * 100 + m) * 100 + ei, ctx);
                    checks += 2;
                }
            }

            /* R = +-m*2^261*G with s = a + b*2^261 colliding g_table, g2_table, p_tab, r_tab. */
            for (int m = 1; m <= 8; ++m) {
                int j2 = ((di + m) % 16) + 1;
                for (int ei_idx = 0; ei_idx < 4; ++ei_idx) {
                    static const int e2_sel[4] = {1, 2, 34, 35};
                    int ei = e2_sel[ei_idx];
                    bn_to_66(small_bn[ei], e_b);
                    BN_mod_mul(s, small_bn[ei], small_bn[di], order, ctx);
                    BN_mod_add(s, s, rg2_k[j2], order, ctx);
                    bn_to_66(s, s_b);
                    check_agree(group, p, order, pub_b, arg->tab->r_g2_rx[j2], s_b, e_b, 1,
                                "grid R=+-j*G2 valid", (di * 100 + m) * 10 + ei_idx, ctx);
                    /* Offset s by m*2^261 so s0 and s1 both collide with small multiples. */
                    BN_set_word(k_p, (BN_ULONG)m);
                    BN_mod_mul(k_p, k_p, two261, order, ctx);
                    BN_mod_add(s_off, s, k_p, order, ctx);
                    bn_to_66(s_off, s_b);
                    check_agree(group, p, order, pub_b, arg->tab->r_g2_rx[j2], s_b, e_b, -1,
                                "grid R=+-j*G2 s+m*2^261", (di * 100 + m) * 10 + ei_idx, ctx);
                    checks += 2;
                }
            }
        }
    }

    arg->checks = checks;
    for (int i = 0; i < N_SMALL_SCALARS; ++i) BN_free(small_bn[i]);
    for (int j = 1; j <= 33; ++j) BN_free(rg_k[j]);
    for (int j = 1; j <= 16; ++j) BN_free(rg2_k[j]);
    EC_POINT_free(pt);
    BN_free(s); BN_free(s_off); BN_free(k_p); BN_free(rx); BN_free(ry); BN_free(two261);
    BN_free(p); BN_free(a); BN_free(b); BN_free(order);
    BN_CTX_free(ctx); EC_GROUP_free(group);
    return NULL;
}

static size_t test_small_grid_and_collisions(const EC_GROUP *group, const BIGNUM *p,
                                             const BIGNUM *order, int nthreads, BN_CTX *ctx) {
    size_t checks = 0;
    rng_t rng;
    rng_seed(&rng, 0x521c011deULL);
    BIGNUM *d = BN_new(), *k = BN_new(), *e = BN_new(), *s = BN_new(), *tmp = BN_new();
    BIGNUM *rx = BN_new(), *ry = BN_new(), *two261 = BN_new();
    BN_one(two261);
    BN_lshift(two261, two261, 261);
    EC_POINT *pt = EC_POINT_new(group);
    unsigned char pub_b[P521_COMPRESSED_BYTES], rx_b[P521_FIELD_BYTES];
    unsigned char s_b[P521_FIELD_BYTES], e_b[P521_FIELD_BYTES];

    /* Table collisions with random and structured scalars: R = +-j*P, +-j*G, +-j*2^261*G (j=1..33). */
    for (int j = 1; j <= 33; ++j) {
        for (int trial = 0; trial < 5; ++trial) {
            if (trial < 3) rand_scalar_nz(&rng, d, order);
            else if (trial == 3) BN_set_word(d, (BN_ULONG)j);
            else { BN_set_word(d, (BN_ULONG)j); BN_mod_mul(d, d, two261, order, ctx); }

            if (trial == 0) rand_scalar_nz(&rng, e, order);
            else if (trial == 1) BN_set_word(e, (BN_ULONG)j);
            else if (trial == 2) { BN_copy(e, order); BN_sub_word(e, (BN_ULONG)j); }
            else if (trial == 3) BN_copy(e, two261);
            else { BN_copy(e, two261); BN_sub_word(e, 1); }

            /* R = +-j*P */
            BN_copy(k, d); BN_mul_word(k, (BN_ULONG)j); BN_nnmod(k, k, order, ctx);
            sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "R=+-j*P valid", j * 10 + trial, ctx);
            sign_case(group, order, d, k, e, 1, pub_b, rx_b, s_b, e_b, ctx);
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "R=+-j*P odd-y", j * 10 + trial, ctx);

            /* R = +-j*G */
            BN_set_word(k, (BN_ULONG)j);
            sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "R=+-j*G valid", j * 10 + trial, ctx);

            /* R = +-j*2^261*G */
            BN_set_word(k, (BN_ULONG)j);
            BN_mod_mul(k, k, two261, order, ctx);
            sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "R=+-j*2^261*G valid", j * 10 + trial, ctx);
            checks += 4;
        }
    }

    /* Precompute small key points (d in 1..33, n-33..n-1) and small R points for threaded grid. */
    small_grid_tables tab;
    memset(&tab, 0, sizeof(tab));
    for (int di = 1; di < N_SMALL_SCALARS; ++di) {
        small_scalar_bn(d, order, di);
        EC_POINT_mul(group, pt, d, NULL, NULL, ctx);
        EC_POINT_point2oct(group, pt, POINT_CONVERSION_COMPRESSED, tab.pub_b[di], P521_COMPRESSED_BYTES, ctx);
    }
    for (int j = 1; j <= 33; ++j) {
        BN_set_word(k, (BN_ULONG)j);
        EC_POINT_mul(group, pt, k, NULL, NULL, ctx);
        EC_POINT_get_affine_coordinates(group, pt, rx, ry, ctx);
        if (BN_is_odd(ry)) BN_sub(k, order, k);
        bn_to_66(rx, tab.r_g_rx[j]);
        bn_to_66(k, tab.r_g_k[j]);
    }
    for (int j = 1; j <= 16; ++j) {
        BN_set_word(k, (BN_ULONG)j);
        BN_mod_mul(k, k, two261, order, ctx);
        EC_POINT_mul(group, pt, k, NULL, NULL, ctx);
        EC_POINT_get_affine_coordinates(group, pt, rx, ry, ctx);
        if (BN_is_odd(ry)) BN_sub(k, order, k);
        bn_to_66(rx, tab.r_g2_rx[j]);
        bn_to_66(k, tab.r_g2_k[j]);
    }

    int nt = nthreads;
    if (nt > N_SMALL_SCALARS - 1) nt = N_SMALL_SCALARS - 1;
    pthread_t threads[64];
    grid_worker_arg gargs[64];
    int total_d = N_SMALL_SCALARS - 1;
    int base = total_d / nt, rem = total_d % nt, cur = 1;
    for (int t = 0; t < nt; ++t) {
        int cnt = base + (t < rem ? 1 : 0);
        gargs[t].tid = t;
        gargs[t].d_begin = cur;
        gargs[t].d_end = cur + cnt;
        gargs[t].tab = &tab;
        gargs[t].checks = 0;
        cur += cnt;
        if (pthread_create(&threads[t], NULL, small_grid_worker, &gargs[t]) != 0)
            fail("grid pthread_create failed", t);
    }
    for (int t = 0; t < nt; ++t) {
        pthread_join(threads[t], NULL);
        checks += gargs[t].checks;
    }

    EC_POINT_free(pt);
    BN_free(d); BN_free(k); BN_free(e); BN_free(s); BN_free(tmp);
    BN_free(rx); BN_free(ry); BN_free(two261);
    return checks;
}

typedef struct {
    int tid;
    long count;
    long start_idx;
    long mutated_checked;
} worker_arg;

static void *random_worker(void *vp) {
    worker_arg *arg = (worker_arg *)vp;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new(), *order = BN_new();
    if (!group || !ctx || !p || !a || !b || !order ||
        !EC_GROUP_get_curve(group, p, a, b, ctx) ||
        !EC_GROUP_get_order(group, order, ctx))
        fail("worker OpenSSL group init failed", arg->tid);
    EC_GROUP_precompute_mult(group, ctx);

    BIGNUM *d = BN_new(), *k = BN_new(), *e = BN_new(), *s = BN_new(), *nege = BN_new();
    BIGNUM *px = BN_new(), *py = BN_new(), *rx = BN_new(), *ry = BN_new();
    EC_POINT *pub = EC_POINT_new(group), *r = EC_POINT_new(group), *chk = EC_POINT_new(group);
    unsigned char pub_b[P521_COMPRESSED_BYTES], rx_b[P521_FIELD_BYTES];
    unsigned char s_b[P521_FIELD_BYTES], e_b[P521_FIELD_BYTES];

    rng_t rng;
    rng_seed(&rng, 0x2026121000000521ULL ^ ((uint64_t)(arg->tid + 1) * 0x9e3779b97f4a7c15ULL));

    for (long i = 0; i < arg->count; ++i) {
        long gidx = arg->start_idx + i;
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, k, order);
        rand_scalar_nz(&rng, e, order);

        if (!EC_POINT_mul(group, pub, d, NULL, NULL, ctx) ||
            EC_POINT_point2oct(group, pub, POINT_CONVERSION_COMPRESSED, pub_b, sizeof(pub_b), ctx) != sizeof(pub_b) ||
            !EC_POINT_get_affine_coordinates(group, pub, px, py, ctx) ||
            !EC_POINT_mul(group, r, k, NULL, NULL, ctx) ||
            !EC_POINT_get_affine_coordinates(group, r, rx, ry, ctx))
            fail("worker point gen failed", gidx);

        if (BN_is_odd(ry) && !BN_sub(k, order, k))
            fail("worker nonce negate failed", gidx);
        if (!BN_mod_mul(s, e, d, order, ctx) || !BN_mod_add(s, s, k, order, ctx))
            fail("worker s gen failed", gidx);
        bn_to_66(rx, rx_b);
        bn_to_66(s, s_b);
        bn_to_66(e, e_b);

        p521_ge fast_pub;
        if (!p521_parse_compressed(&fast_pub, pub_b))
            fail("valid compressed pubkey rejected", gidx);
        check_fe_eq_bn(&fast_pub.x, px, "pubkey x mismatch", gidx);
        check_fe_eq_bn(&fast_pub.y, py, "pubkey y mismatch", gidx);

        int fast_ok = p521_schnorr_core_verify(&fast_pub, rx_b, s_b, e_b);
        BN_sub(nege, order, e);
        int ossl_ok = oracle_sum(group, chk, s, pub, nege, ctx) &&
                      !EC_POINT_is_at_infinity(group, chk) &&
                      EC_POINT_get_affine_coordinates(group, chk, px, py, ctx) == 1 &&
                      BN_cmp(px, rx) == 0 && !BN_is_odd(py);
        if (!fast_ok || fast_ok != ossl_ok)
            fail("valid random triple rejected or disagreed with OpenSSL", gidx);

        /* Mutate one field per triple and verify both fast and OpenSSL reject identically. */
        unsigned char mpub[P521_COMPRESSED_BYTES], mrx[P521_FIELD_BYTES];
        unsigned char ms[P521_FIELD_BYTES], me[P521_FIELD_BYTES];
        memcpy(mpub, pub_b, sizeof(mpub));
        memcpy(mrx, rx_b, sizeof(mrx));
        memcpy(ms, s_b, sizeof(ms));
        memcpy(me, e_b, sizeof(me));
        uint64_t rbits = rng_u64(&rng);
        int kind = (int)(rbits & 3);
        int bit = (int)((rbits >> 2) % (kind == 3 ? P521_COMPRESSED_BYTES * 8 : P521_FIELD_BYTES * 8));
        if (kind == 0) ms[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        else if (kind == 1) mrx[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        else if (kind == 2) me[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        else mpub[bit >> 3] ^= (unsigned char)(1u << (bit & 7));

        int mfast = p521_schnorr_verify_compressed(mpub, mrx, ms, me);
        int mossl = 0;
        if ((mpub[0] == 0x02 || mpub[0] == 0x03) &&
            EC_POINT_oct2point(group, pub, mpub, sizeof(mpub), ctx) == 1) {
            BN_bin2bn(mrx, P521_FIELD_BYTES, rx);
            BN_bin2bn(ms, P521_FIELD_BYTES, s);
            BN_bin2bn(me, P521_FIELD_BYTES, e);
            if (BN_cmp(rx, p) < 0 && BN_cmp(s, order) < 0 && BN_cmp(e, order) < 0) {
                if (BN_is_zero(e)) BN_zero(nege); else BN_sub(nege, order, e);
                if (oracle_sum(group, chk, s, pub, nege, ctx) &&
                    !EC_POINT_is_at_infinity(group, chk) &&
                    EC_POINT_get_affine_coordinates(group, chk, px, py, ctx) == 1 &&
                    BN_cmp(px, rx) == 0 && !BN_is_odd(py))
                    mossl = 1;
            }
        }
        if (mfast != 0 || mfast != mossl)
            fail("mutated random triple accepted or disagreed with OpenSSL", gidx);
        arg->mutated_checked++;
    }

    EC_POINT_free(pub); EC_POINT_free(r); EC_POINT_free(chk);
    BN_free(d); BN_free(k); BN_free(e); BN_free(s); BN_free(nege);
    BN_free(px); BN_free(py); BN_free(rx); BN_free(ry);
    BN_free(p); BN_free(a); BN_free(b); BN_free(order);
    BN_CTX_free(ctx); EC_GROUP_free(group);
    return NULL;
}

int main(int argc, char **argv) {
    long total = argc >= 2 ? strtol(argv[1], NULL, 10) : 100000;
    int nthreads = argc >= 3 ? (int)strtol(argv[2], NULL, 10) : 8;
    if (total < 1 || nthreads < 1 || nthreads > 64) {
        fprintf(stderr, "usage: %s [num_random_triples >= 1] [threads 1..64]\n", argv[0]);
        return 64;
    }

    p521_fast_init();
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new(), *order = BN_new();
    if (!group || !ctx || !EC_GROUP_get_curve(group, p, a, b, ctx) ||
        !EC_GROUP_get_order(group, order, ctx))
        fail("OpenSSL init failed", -1);
    EC_GROUP_precompute_mult(group, ctx);

    size_t field_checks = test_field_layer(p, ctx);
    size_t parse_checks = test_parse_compressed(group, ctx);
    test_bench_vector(group, p, order, ctx);
    size_t edge_checks = test_edge_signatures(group, p, order, ctx);
    size_t grid_checks = test_small_grid_and_collisions(group, p, order, nthreads, ctx);
#ifdef P521_COUNT_FALLBACKS
    /* Equal-y additions counted at three points: before, after the rejects, after the valid ones. */
    uint64_t eq_add[3] = {0, 0, 0}, eq_dbl[3] = {0, 0, 0};
    p521_fast_get_equal_y_counts(&eq_add[0], &eq_dbl[0]);
#endif
    size_t equal_y_rejects = test_equal_y_rejects(group, p, order, ctx);
#ifdef P521_COUNT_FALLBACKS
    p521_fast_get_equal_y_counts(&eq_add[1], &eq_dbl[1]);
#endif
    size_t equal_y_valid = test_equal_y_valid(group, p, order, ctx);
#ifdef P521_COUNT_FALLBACKS
    p521_fast_get_equal_y_counts(&eq_add[2], &eq_dbl[2]);
#endif
#if defined(__x86_64__) && defined(P521_FAST_X86)
    ktest kt;
    test_x86_kernels(&kt, p, ctx);
#endif

    pthread_t threads[64];
    worker_arg args[64];
    long base = total / nthreads, rem = total % nthreads, cursor = 0;
    for (int t = 0; t < nthreads; ++t) {
        args[t].tid = t;
        args[t].count = base + (t < rem ? 1 : 0);
        args[t].start_idx = cursor;
        args[t].mutated_checked = 0;
        cursor += args[t].count;
        if (pthread_create(&threads[t], NULL, random_worker, &args[t]) != 0)
            fail("pthread_create failed", t);
    }
    long mutated_total = 0;
    for (int t = 0; t < nthreads; ++t) {
        pthread_join(threads[t], NULL);
        mutated_total += args[t].mutated_checked;
    }

    printf("PASS (%s): field_checks=%zu parse_checks=%zu all_bit_flips=%d edge_checks=%zu "
           "grid_checks=%zu equal_y_rejects=%zu equal_y_valid=%zu random_valid=%ld random_mutated=%ld",
           p521_fast_version(), field_checks, parse_checks,
           P521_FIELD_BYTES * 8 * 3 + P521_COMPRESSED_BYTES * 8,
           edge_checks, grid_checks, equal_y_rejects, equal_y_valid, total, mutated_total);
#ifdef P521_COUNT_FALLBACKS
    uint64_t h0_hits = 0, d0_hits = 0;
    int has_fused = p521_fast_get_fallback_counts(&h0_hits, &d0_hits);
    if (has_fused) {
        printf(" dbl_add_h0=%llu dbl_add_d0=%llu",
               (unsigned long long)h0_hits, (unsigned long long)d0_hits);
        if (h0_hits < 1000 || d0_hits < 1000) {
            printf("\n");
            fail("fused double-and-add fallback branches hit fewer than 1000 times", -1);
        }
    }
    /* rejected/valid: additions of equal-y points in each of the two groups of cases */
    uint64_t add_rej = eq_add[1] - eq_add[0], add_ok = eq_add[2] - eq_add[1];
    uint64_t dbl_rej = eq_dbl[1] - eq_dbl[0], dbl_ok = eq_dbl[2] - eq_dbl[1];
    printf(" equal_y_add=%llu/%llu equal_y_dbl_add=%llu/%llu", (unsigned long long)add_rej,
           (unsigned long long)add_ok, (unsigned long long)dbl_rej, (unsigned long long)dbl_ok);
    if (add_rej < EQUAL_Y_MIN_HITS || add_ok < EQUAL_Y_MIN_HITS ||
        (has_fused && (dbl_rej < EQUAL_Y_MIN_HITS || dbl_ok < EQUAL_Y_MIN_HITS))) {
        printf("\n");
        fail("too few additions of two points with equal y and different x", -1);
    }
#endif
#if defined(__x86_64__) && defined(P521_FAST_X86)
    printf(" kernel_checks=%zu kernel_carry=%zu/%zu/%zu/%zu kernel_second_wrap=%zu/%zu/%zu/%zu",
           kt.checks, kt.carry[K_MUL], kt.carry[K_SQR], kt.carry[K_SQRN], kt.carry[K_WEAK],
           kt.second[K_MUL], kt.second[K_SQR], kt.second[K_SQRN], kt.second[K_WEAK]);
#endif
    printf("\n");

    BN_free(p); BN_free(a); BN_free(b); BN_free(order);
    BN_CTX_free(ctx); EC_GROUP_free(group);
    return 0;
}
