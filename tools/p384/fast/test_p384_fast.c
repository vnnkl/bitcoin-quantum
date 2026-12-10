/*
 * Differential test for tools/p384/fast against OpenSSL (secp384r1).
 *
 * Covers:
 *   1. Exact match with tools/p521/p521_bench.c (-DBENCH_CURVE=384) fixed vector,
 *      plus every single-bit flip of s, R.x, e, and the compressed pubkey.
 *   2. Field arithmetic (normalize, equal, is_zero, is_odd, from_bytes/to_bytes,
 *      add, sub, neg, mul, sqr, inv, sqrt, aliasing) against OpenSSL BIGNUM on
 *      edge values (0, 1, p-1, p, values near 2^384, Solinas constant c = 2^384-p,
 *      limb-boundary patterns, and unreduced inputs across [p, 2^384 - 1]) plus
 *      5,000 random canonical and unreduced inputs.
 *   3. Direct verification of p384_scalar_decompose on >= 100,000 random inputs
 *      plus adversarial scalars (small, near n, powers of 2, near sqrt(n), n/k,
 *      and Fibonacci chains): checks v1 != 0, v2 != 0, 192-bit bounds, and
 *      v1 * e == +-v2 (mod n).
 *   4. Compressed SEC1 point decoding vs EC_POINT_oct2point.
 *   5. Edge signatures and exceptional-case collisions: odd-y R, s >= n, e >= n,
 *      R.x >= p, off-curve/non-canonical pubkeys, infinity (s = e = 0, s = e*d),
 *      e = 0, s = 0, special/Fibonacci challenges, R = +-P, R = +-j*P (j = 1..33),
 *      R = +-j*G, R = +-j*(2^192*G), P paired with small G/G2 multiples, and
 *      brute-force small keys and small scalars.
 *   6. N random key/challenge/signature triples (default 100,000) generated with
 *      OpenSSL: accepts every valid one, rejects a mutated copy of each, and
 *      matches OpenSSL EC_POINT arithmetic on every case.
 *
 * Usage: test_p384_fast [num_random_triples] [num_threads]
 */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "p384_fast.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void bn_to_48(const BIGNUM *v, unsigned char out[P384_FIELD_BYTES]) {
    if (BN_bn2binpad(v, out, P384_FIELD_BYTES) != P384_FIELD_BYTES)
        fail("BN_bn2binpad failed", -1);
}

static void limbs_to_bn(BIGNUM *out, const uint64_t *v, int n) {
    BIGNUM *tmp = BN_new();
    BN_zero(out);
    for (int i = n - 1; i >= 0; --i) {
        if (!BN_lshift(out, out, 64) || !BN_set_word(tmp, v[i]) || !BN_add(out, out, tmp))
            fail("limbs_to_bn failed", -1);
    }
    BN_free(tmp);
}

static void fe_to_bn_mod(BIGNUM *out, const p384_fe *a, const BIGNUM *p, BN_CTX *ctx) {
    BIGNUM *tmp = BN_new();
    BN_zero(out);
    for (int i = 7; i >= 0; --i) {
        if (!BN_lshift(out, out, 48))
            fail("fe_to_bn_mod lshift failed", -1);
        int64_t v = a->v[i];
        uint64_t mag = v < 0 ? ((uint64_t)0 - (uint64_t)v) : (uint64_t)v;
        if (!BN_set_word(tmp, mag))
            fail("fe_to_bn_mod set_word failed", -1);
        if (v < 0) {
            if (!BN_sub(out, out, tmp))
                fail("fe_to_bn_mod sub failed", -1);
        } else {
            if (!BN_add(out, out, tmp))
                fail("fe_to_bn_mod add failed", -1);
        }
    }
    if (!BN_nnmod(out, out, p, ctx))
        fail("fe_to_bn_mod nnmod failed", -1);
    BN_free(tmp);
}

static void check_fe_eq_bn(const p384_fe *got, const BIGNUM *want, const char *what, long idx) {
    unsigned char gb[P384_FIELD_BYTES], wb[P384_FIELD_BYTES];
    p384_fe_to_bytes(gb, got);
    bn_to_48(want, wb);
    if (memcmp(gb, wb, P384_FIELD_BYTES) != 0)
        fail(what, idx);
}

static void check_fe_reduced(const p384_fe *a, long idx) {
    const int64_t lim = (1LL << 48) + (1LL << 34);
    for (int i = 0; i < 8; ++i)
        if (a->v[i] < -lim || a->v[i] > lim)
            fail("reduced p384_fe limb out of bounds", idx);
}

static void check_fe_canonical(const p384_fe *a, const BIGNUM *p, long idx) {
    BIGNUM *raw = BN_new(), *tmp = BN_new();
    BN_zero(raw);
    for (int i = 7; i >= 0; --i) {
        if (a->v[i] < 0 || a->v[i] > 0x0000ffffffffffffLL)
            fail("normalized p384_fe limb out of [0, 2^48 - 1]", idx);
        BN_lshift(raw, raw, 48);
        BN_set_word(tmp, (uint64_t)a->v[i]);
        BN_add(raw, raw, tmp);
    }
    if (BN_cmp(raw, p) >= 0)
        fail("normalized p384_fe is >= p", idx);
    BN_free(raw); BN_free(tmp);
}

static void check_unary_field(const p384_fe *a, const BIGNUM *p, BN_CTX *ctx, long idx, int do_exp) {
    BIGNUM *ba = BN_new(), *br = BN_new(), *bs = BN_new();
    fe_to_bn_mod(ba, a, p, ctx);

    p384_fe red = *a;
    p384_fe_reduce(&red);
    check_fe_reduced(&red, idx);
    check_fe_eq_bn(&red, ba, "fe_reduce mismatch", idx);

    p384_fe norm = *a;
    p384_fe_normalize(&norm);
    check_fe_canonical(&norm, p, idx);
    check_fe_eq_bn(&norm, ba, "fe_normalize mismatch", idx);

    if (p384_fe_is_zero(a) != BN_is_zero(ba))
        fail("fe_is_zero mismatch", idx);
    if (p384_fe_is_odd(a) != BN_is_odd(ba))
        fail("fe_is_odd mismatch", idx);

    unsigned char buf[P384_FIELD_BYTES];
    p384_fe rt;
    p384_fe_to_bytes(buf, a);
    if (!p384_fe_from_bytes(&rt, buf) || !p384_fe_equal(&rt, a))
        fail("fe_to_bytes/from_bytes round-trip failed", idx);

    p384_fe neg, neg_alias = *a;
    p384_fe_neg(&neg, a);
    p384_fe_neg(&neg_alias, &neg_alias);
    BN_zero(br);
    BN_mod_sub(br, br, ba, p, ctx);
    check_fe_eq_bn(&neg, br, "fe_neg mismatch", idx);
    if (!p384_fe_equal(&neg, &neg_alias))
        fail("fe_neg alias mismatch", idx);

    p384_fe sq, sq_alias = *a;
    p384_fe_sqr(&sq, a);
    p384_fe_sqr(&sq_alias, &sq_alias);
    BN_mod_sqr(br, ba, p, ctx);
    check_fe_eq_bn(&sq, br, "fe_sqr mismatch", idx);
    if (!p384_fe_equal(&sq, &sq_alias))
        fail("fe_sqr alias mismatch", idx);

    if (do_exp) {
        p384_fe inv, inv_alias = *a;
        p384_fe_inv(&inv, a);
        p384_fe_inv(&inv_alias, &inv_alias);
        check_fe_canonical(&inv, p, idx);
        if (!p384_fe_equal(&inv, &inv_alias))
            fail("fe_inv alias mismatch", idx);
        if (BN_is_zero(ba)) {
            if (!p384_fe_is_zero(&inv))
                fail("fe_inv(0) != 0", idx);
        } else {
            if (!BN_mod_inverse(br, ba, p, ctx))
                fail("BN_mod_inverse failed", idx);
            check_fe_eq_bn(&inv, br, "fe_inv mismatch", idx);
        }

        p384_fe root, root_alias = *a;
        int ok = p384_fe_sqrt(&root, a);
        int ok_alias = p384_fe_sqrt(&root_alias, &root_alias);
        if (ok != ok_alias)
            fail("fe_sqrt alias return mismatch", idx);
        int bn_ok = (BN_mod_sqrt(bs, ba, p, ctx) != NULL);
        if (ok != bn_ok)
            fail("fe_sqrt residue status mismatch", idx);
        if (ok) {
            check_fe_canonical(&root, p, idx);
            if (!p384_fe_equal(&root, &root_alias))
                fail("fe_sqrt alias value mismatch", idx);
            p384_fe r2;
            p384_fe_sqr(&r2, &root);
            check_fe_eq_bn(&r2, ba, "fe_sqrt squared mismatch", idx);
        }
    }

    BN_free(ba); BN_free(br); BN_free(bs);
}

static void check_binary_field(const p384_fe *a, const p384_fe *b, const BIGNUM *p, BN_CTX *ctx, long idx) {
    BIGNUM *ba = BN_new(), *bb = BN_new(), *br = BN_new();
    fe_to_bn_mod(ba, a, p, ctx);
    fe_to_bn_mod(bb, b, p, ctx);

    if (p384_fe_equal(a, b) != (BN_cmp(ba, bb) == 0))
        fail("fe_equal mismatch", idx);

    p384_fe out, al = *a, bl = *b;
    p384_fe_add(&out, a, b);
    p384_fe_add(&al, &al, b);
    p384_fe_add(&bl, a, &bl);
    BN_mod_add(br, ba, bb, p, ctx);
    check_fe_eq_bn(&out, br, "fe_add mismatch", idx);
    if (!p384_fe_equal(&out, &al) || !p384_fe_equal(&out, &bl))
        fail("fe_add alias mismatch", idx);

    al = *a; bl = *b;
    p384_fe_sub(&out, a, b);
    p384_fe_sub(&al, &al, b);
    p384_fe_sub(&bl, a, &bl);
    BN_mod_sub(br, ba, bb, p, ctx);
    check_fe_eq_bn(&out, br, "fe_sub mismatch", idx);
    if (!p384_fe_equal(&out, &al) || !p384_fe_equal(&out, &bl))
        fail("fe_sub alias mismatch", idx);

    al = *a; bl = *b;
    p384_fe_mul(&out, a, b);
    p384_fe_mul(&al, &al, b);
    p384_fe_mul(&bl, a, &bl);
    BN_mod_mul(br, ba, bb, p, ctx);
    check_fe_eq_bn(&out, br, "fe_mul mismatch", idx);
    if (!p384_fe_equal(&out, &al) || !p384_fe_equal(&out, &bl))
        fail("fe_mul alias mismatch", idx);

    BN_free(ba); BN_free(bb); BN_free(br);
}

static size_t test_field_layer(const BIGNUM *p, BN_CTX *ctx) {
    static const int64_t P8[8] = {
        0x0000ffffffffLL, 0x000000000000LL, 0xfffeffffffffLL, 0xffffffffffffLL,
        0xffffffffffffLL, 0xffffffffffffLL, 0xffffffffffffLL, 0xffffffffffffLL
    };
    const int64_t m48 = 0x0000ffffffffffffLL;
    p384_fe edges[96];
    size_t ne = 0;

    for (int64_t k = -3; k <= 4; ++k) {
        memset(&edges[ne], 0, sizeof(p384_fe));
        edges[ne++].v[0] = k;
    }
    /* p - 2, p - 1, p, p + 1, p + 2, -p */
    for (int d = -2; d <= 2; ++d) {
        memcpy(edges[ne].v, P8, sizeof(P8));
        edges[ne].v[0] += d;
        ne++;
    }
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = -P8[i];
    ne++;
    /* Multiples of p: 2p, 16p, -16p, 63p */
    const int64_t mults[] = {2, 16, -16, 63};
    for (size_t m = 0; m < sizeof(mults) / sizeof(mults[0]); ++m) {
        for (int i = 0; i < 8; ++i) edges[ne].v[i] = mults[m] * P8[i];
        ne++;
    }
    /* Near 2^384 and documented arbitrary int64_t extremes (INT64_MIN, INT64_MAX) */
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = m48;
    ne++;
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = -m48;
    ne++;
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = INT64_MAX;
    ne++;
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = INT64_MIN;
    ne++;
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = (i & 1) ? INT64_MAX : INT64_MIN;
    ne++;
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = (i & 1) ? INT64_MIN : INT64_MAX;
    ne++;
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = 1LL << 48;
    ne++;
    for (int i = 0; i < 8; ++i) edges[ne].v[i] = -(1LL << 48);
    ne++;
    /* Individual limb boundary injections */
    const int64_t vals[] = {0xffffffffLL, m48, 1LL << 48, -m48, INT64_MAX, INT64_MIN};
    for (int limb = 0; limb < 8; ++limb) {
        for (size_t k = 0; k < sizeof(vals) / sizeof(vals[0]); ++k) {
            memset(&edges[ne], 0, sizeof(p384_fe));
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
        p384_fe m = edges[i], s;
        p384_fe_mul(&m, &m, &m);
        p384_fe_sqr(&s, &edges[i]);
        if (!p384_fe_equal(&m, &s))
            fail("fe_mul(a, a, a) != fe_sqr(a)", (long)i);
    }

    /* from_bytes boundary checks. */
    unsigned char b[P384_FIELD_BYTES];
    p384_fe fe;
    memset(b, 0xff, sizeof(b));
    if (p384_fe_from_bytes(&fe, b)) fail("accepted 2^384 - 1", -1);
    bn_to_48(p, b);
    if (p384_fe_from_bytes(&fe, b)) fail("accepted p", -1);
    b[47] = 0xfe;
    if (!p384_fe_from_bytes(&fe, b)) fail("rejected p - 1", -1);
    bn_to_48(p, b);
    b[43] = 0x01; /* p + 2^32 */
    if (p384_fe_from_bytes(&fe, b)) fail("accepted p + 2^32", -1);
    memset(b, 0, sizeof(b));
    if (!p384_fe_from_bytes(&fe, b) || !p384_fe_is_zero(&fe)) fail("rejected 0", -1);
    checks += 5;

    /* Random canonical and unreduced signed int64_t limb tests. */
    rng_t rng;
    rng_seed(&rng, 0x384f1e1dULL);
    for (int i = 0; i < 5000; ++i) {
        p384_fe a, c;
        if (i & 1) {
            for (int k = 0; k < 8; ++k) {
                a.v[k] = (int64_t)rng_u64(&rng);
                c.v[k] = (int64_t)rng_u64(&rng);
            }
        } else {
            for (int k = 0; k < 8; ++k) {
                a.v[k] = (int64_t)(rng_u64(&rng) & (uint64_t)m48);
                c.v[k] = (int64_t)(rng_u64(&rng) & (uint64_t)m48);
            }
        }
        check_binary_field(&a, &c, p, ctx, i);
        check_unary_field(&a, p, ctx, i, i < 1000);
        if (i < 500) {
            p384_fe sq, nsq;
            p384_fe_sqr(&sq, &a);
            p384_fe_neg(&nsq, &sq);
            check_unary_field(&sq, p, ctx, i, 1);
            check_unary_field(&nsq, p, ctx, i, 1);
            checks += 2;
        }
        checks += 2;
    }
    return checks;
}

static void check_one_decompose(const BIGNUM *e_bn, const BIGNUM *order, BN_CTX *ctx, long idx) {
    unsigned char eb[P384_FIELD_BYTES];
    uint64_t v1[3], v2[3];
    int v2_neg = -1;
    bn_to_48(e_bn, eb);
    int ok = p384_scalar_decompose(v1, v2, &v2_neg, eb);
    if (BN_is_zero(e_bn) || BN_cmp(e_bn, order) >= 0) {
        if (ok != 0)
            fail("scalar_decompose accepted out-of-range e", idx);
        return;
    }
    if (ok != 1)
        fail("scalar_decompose rejected valid e", idx);
    if ((v1[0] | v1[1] | v1[2]) == 0)
        fail("scalar_decompose returned v1 == 0", idx);
    if ((v2[0] | v2[1] | v2[2]) == 0)
        fail("scalar_decompose returned v2 == 0", idx);
    if (v2_neg != 0 && v2_neg != 1)
        fail("scalar_decompose returned invalid v2_neg", idx);

    /* Both v1 and v2 fit in uint64_t[3], hence strictly < 2^192. Verify v1*e == +-v2 mod n. */
    BIGNUM *bv1 = BN_new(), *bv2 = BN_new(), *lhs = BN_new(), *rhs = BN_new();
    limbs_to_bn(bv1, v1, 3);
    limbs_to_bn(bv2, v2, 3);
    if (BN_num_bits(bv1) > 192 || BN_num_bits(bv2) > 192)
        fail("scalar_decompose exceeded 192-bit bound", idx);
    if (!BN_mod_mul(lhs, bv1, e_bn, order, ctx))
        fail("BN_mod_mul failed", idx);
    if (v2_neg) {
        if (!BN_sub(rhs, order, bv2))
            fail("BN_sub failed", idx);
    } else {
        BN_copy(rhs, bv2);
    }
    if (BN_cmp(lhs, rhs) != 0)
        fail("scalar_decompose congruence mismatch", idx);
    BN_free(bv1); BN_free(bv2); BN_free(lhs); BN_free(rhs);
}

static size_t test_scalar_decompose(const BIGNUM *order, BN_CTX *ctx) {
    size_t checks = 0;
    BIGNUM *e = BN_new(), *tmp = BN_new();
    /* Out-of-range rejections: 0, n, n + 1, 2^384 - 1. */
    BN_zero(e); check_one_decompose(e, order, ctx, -1); checks++;
    BN_copy(e, order); check_one_decompose(e, order, ctx, -2); checks++;
    BN_add_word(e, 1); check_one_decompose(e, order, ctx, -3); checks++;
    unsigned char allff[P384_FIELD_BYTES];
    memset(allff, 0xff, sizeof(allff));
    BN_bin2bn(allff, P384_FIELD_BYTES, e);
    check_one_decompose(e, order, ctx, -4); checks++;

    /* Small and near-n scalars. */
    for (BN_ULONG k = 1; k <= 128; ++k) {
        BN_set_word(e, k); check_one_decompose(e, order, ctx, (long)k); checks++;
        BN_copy(e, order); BN_sub_word(e, k); check_one_decompose(e, order, ctx, (long)k); checks++;
    }
    /* Powers of 2 around limb and half-size boundaries. */
    const int shifts[] = {31, 32, 62, 63, 64, 127, 128, 129, 189, 190, 191, 192, 193, 194, 255, 256, 319, 320, 382, 383};
    for (size_t i = 0; i < sizeof(shifts) / sizeof(shifts[0]); ++i) {
        for (int off = -8; off <= 8; ++off) {
            BN_one(e);
            BN_lshift(e, e, shifts[i]);
            if (off < 0) BN_sub_word(e, (BN_ULONG)(-off));
            if (off > 0) BN_add_word(e, (BN_ULONG)off);
            if (!BN_is_zero(e) && BN_cmp(e, order) < 0) {
                check_one_decompose(e, order, ctx, (long)(i * 100 + off));
                checks++;
            }
        }
    }
    /* Near floor(sqrt(n)) via binary search. */
    BIGNUM *lo = BN_new(), *hi = BN_new(), *mid = BN_new(), *sq = BN_new();
    BN_one(lo); BN_lshift(lo, lo, 191);
    BN_one(hi); BN_lshift(hi, hi, 192);
    while (BN_cmp(lo, hi) < 0) {
        BN_add(mid, lo, hi); BN_add_word(mid, 1); BN_rshift1(mid, mid);
        BN_sqr(sq, mid, ctx);
        if (BN_cmp(sq, order) <= 0) BN_copy(lo, mid); else { BN_copy(hi, mid); BN_sub_word(hi, 1); }
    }
    for (int off = -32; off <= 32; ++off) {
        BN_copy(e, lo);
        if (off < 0) BN_sub_word(e, (BN_ULONG)(-off));
        if (off > 0) BN_add_word(e, (BN_ULONG)off);
        check_one_decompose(e, order, ctx, off);
        checks++;
    }
    BN_free(lo); BN_free(hi); BN_free(mid); BN_free(sq);

    /* Fibonacci numbers up to n (maximal Euclidean quotient chain length). */
    BIGNUM *f0 = BN_new(), *f1 = BN_new(), *f2 = BN_new();
    BN_one(f0); BN_set_word(f1, 2);
    for (long i = 0; ; ++i) {
        BN_add(f2, f0, f1);
        if (BN_cmp(f2, order) >= 0) break;
        check_one_decompose(f2, order, ctx, i);
        BN_sub(tmp, order, f2);
        check_one_decompose(tmp, order, ctx, i);
        checks += 2;
        BN_copy(f0, f1); BN_copy(f1, f2);
    }
    BN_free(f0); BN_free(f1); BN_free(f2);

    /* Rational multiples floor(j * n / k) +- 1 for small k (hits large single-step quotients). */
    BIGNUM *rem = BN_new(), *div = BN_new();
    for (BN_ULONG k = 2; k <= 32; ++k) {
        BN_set_word(div, k);
        for (BN_ULONG j = 1; j < k; ++j) {
            BN_copy(tmp, order);
            BN_mul_word(tmp, j);
            BN_div(e, rem, tmp, div, ctx);
            for (int off = -1; off <= 1; ++off) {
                BN_copy(tmp, e);
                if (off < 0) BN_sub_word(tmp, 1);
                if (off > 0) BN_add_word(tmp, 1);
                if (!BN_is_zero(tmp) && BN_cmp(tmp, order) < 0) {
                    check_one_decompose(tmp, order, ctx, (long)(k * 100 + j));
                    checks++;
                }
            }
        }
    }
    BN_free(rem); BN_free(div);

    /* 100,000 random valid scalars in [1, n - 1] (plus varying bit lengths). */
    rng_t rng;
    rng_seed(&rng, 0x384deca1ULL);
    unsigned char buf[P384_FIELD_BYTES];
    for (long i = 0; i < 100000; ++i) {
        do {
            rng_bytes(&rng, buf, sizeof(buf));
            if ((i & 7) == 0) {
                int drop = (int)(rng_u64(&rng) % 44);
                memset(buf, 0, (size_t)drop);
            }
            BN_bin2bn(buf, P384_FIELD_BYTES, e);
        } while (BN_is_zero(e) || BN_cmp(e, order) >= 0);
        check_one_decompose(e, order, ctx, i);
        checks++;
    }
    BN_free(e); BN_free(tmp);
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
                                  const unsigned char pub_comp[P384_COMPRESSED_BYTES],
                                  const unsigned char rx_b[P384_FIELD_BYTES],
                                  const unsigned char s_b[P384_FIELD_BYTES],
                                  const unsigned char e_b[P384_FIELD_BYTES],
                                  BN_CTX *ctx) {
    int ret = 0;
    EC_POINT *pub = EC_POINT_new(group);
    EC_POINT *r = EC_POINT_new(group);
    BIGNUM *rx = BN_bin2bn(rx_b, P384_FIELD_BYTES, NULL);
    BIGNUM *s = BN_bin2bn(s_b, P384_FIELD_BYTES, NULL);
    BIGNUM *e = BN_bin2bn(e_b, P384_FIELD_BYTES, NULL);
    BIGNUM *neg_e = BN_new();
    BIGNUM *x = BN_new();
    BIGNUM *y = BN_new();
    if (!pub || !r || !rx || !s || !e || !neg_e || !x || !y)
        fail("OpenSSL allocation failed", -1);

    /*
     * Oracle note: this matches p384_fast.h's contract, which is stricter than
     * the p384_schnorr_core op in tools/p521/p521_bench.c (-DBENCH_CURVE=384).
     * p384_fast rejects s >= n and e >= n (matching BIP-340's rejection of
     * s >= n), whereas p384_schnorr_core passes s and e straight to OpenSSL's
     * EC_POINT_mul, which reduces them modulo n. For canonical inputs s, e < n
     * (including all benchmark inputs) the two definitions agree.
     */
    if ((pub_comp[0] == 0x02 || pub_comp[0] == 0x03) &&
        EC_POINT_oct2point(group, pub, pub_comp, P384_COMPRESSED_BYTES, ctx) == 1 &&
        BN_cmp(rx, p) < 0 && BN_cmp(s, order) < 0 && BN_cmp(e, order) < 0) {
        if (BN_is_zero(e))
            BN_zero(neg_e);
        else if (!BN_sub(neg_e, order, e))
            fail("BN_sub failed", -1);
        if (oracle_sum(group, r, s, pub, neg_e, ctx) && !EC_POINT_is_at_infinity(group, r) &&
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
                        const unsigned char pub_comp[P384_COMPRESSED_BYTES],
                        const unsigned char rx_b[P384_FIELD_BYTES],
                        const unsigned char s_b[P384_FIELD_BYTES],
                        const unsigned char e_b[P384_FIELD_BYTES],
                        int expected, const char *label, long idx, BN_CTX *ctx) {
    int got = p384_schnorr_verify_compressed(pub_comp, rx_b, s_b, e_b);
    int ref = openssl_schnorr_oracle(group, p, order, pub_comp, rx_b, s_b, e_b, ctx);
    if (got != ref || (expected >= 0 && got != expected)) {
        fprintf(stderr, "  got=%d ref=%d expected=%d\n", got, ref, expected);
        fprintf(stderr, "  pub="); for (int i = 0; i < P384_COMPRESSED_BYTES; ++i) fprintf(stderr, "%02x", pub_comp[i]);
        fprintf(stderr, "\n  rx ="); for (int i = 0; i < P384_FIELD_BYTES; ++i) fprintf(stderr, "%02x", rx_b[i]);
        fprintf(stderr, "\n  s  ="); for (int i = 0; i < P384_FIELD_BYTES; ++i) fprintf(stderr, "%02x", s_b[i]);
        fprintf(stderr, "\n  e  ="); for (int i = 0; i < P384_FIELD_BYTES; ++i) fprintf(stderr, "%02x", e_b[i]);
        fprintf(stderr, "\n");
        fail(label, idx);
    }
}

static size_t test_parse_compressed(const EC_GROUP *group, const BIGNUM *p, BN_CTX *ctx) {
    size_t checks = 0;
    unsigned char enc[P384_COMPRESSED_BYTES];
    EC_POINT *pt = EC_POINT_new(group);
    BIGNUM *bx = BN_new(), *by = BN_new(), *tmp = BN_new();
    p384_ge got;

    const unsigned char bad_prefix[] = {0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xff};
    for (size_t i = 0; i < sizeof(bad_prefix); ++i) {
        memset(enc, 0, sizeof(enc));
        enc[0] = bad_prefix[i];
        if (p384_parse_compressed(&got, enc))
            fail("parse_compressed accepted bad prefix", (long)i);
        checks++;
    }
    for (unsigned char pfx = 0x02; pfx <= 0x03; ++pfx) {
        memset(enc, 0xff, sizeof(enc)); enc[0] = pfx;
        if (p384_parse_compressed(&got, enc)) fail("parse_compressed accepted 2^384-1", pfx);
        bn_to_48(p, enc + 1);
        if (p384_parse_compressed(&got, enc)) fail("parse_compressed accepted p", pfx);
        BN_copy(tmp, p); BN_add_word(tmp, 1); bn_to_48(tmp, enc + 1);
        if (p384_parse_compressed(&got, enc)) fail("parse_compressed accepted p+1", pfx);
        checks += 3;
    }

    rng_t rng;
    rng_seed(&rng, 0x384dec0deULL);
    for (int i = 0; i < 628; ++i) {
        memset(enc, 0, sizeof(enc));
        if (i < 64) {
            enc[48] = (unsigned char)i;
        } else if (i < 128) {
            BN_copy(tmp, p);
            BN_sub_word(tmp, (BN_ULONG)(i - 63));
            bn_to_48(tmp, enc + 1);
        } else {
            rng_bytes(&rng, enc + 1, P384_FIELD_BYTES);
        }
        for (unsigned char pfx = 0x02; pfx <= 0x03; ++pfx) {
            enc[0] = pfx;
            int ok_fast = p384_parse_compressed(&got, enc);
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
    EC_POINT_free(pt); BN_free(bx); BN_free(by); BN_free(tmp);
    return checks;
}

static void pattern_scalar(BIGNUM *out, const BIGNUM *order, BN_CTX *ctx, int mul, int add) {
    unsigned char buf[P384_FIELD_BYTES];
    for (int i = 0; i < P384_FIELD_BYTES; ++i)
        buf[i] = (unsigned char)(i * mul + add);
    if (!BN_bin2bn(buf, P384_FIELD_BYTES, out) || !BN_nnmod(out, out, order, ctx) || BN_is_zero(out))
        fail("pattern_scalar failed", -1);
}

static void test_bench_vector(const EC_GROUP *group, const BIGNUM *p, const BIGNUM *order, BN_CTX *ctx) {
    static const unsigned char want_pub[P384_COMPRESSED_BYTES] = {
        0x02, 0xb8, 0x98, 0x2a, 0xdc, 0x20, 0x35, 0xab, 0xc8, 0x29, 0xd3, 0x94, 0x7e, 0x33, 0x7e, 0x86,
        0x79, 0x33, 0x8d, 0x0c, 0x47, 0xd6, 0x9e, 0x75, 0x41, 0x7c, 0xd6, 0x1b, 0x45, 0xc0, 0x00, 0xf1,
        0xe0, 0xf3, 0x72, 0x72, 0x7d, 0x75, 0xac, 0xfd, 0x3c, 0x02, 0x57, 0x99, 0x45, 0x15, 0xf6, 0xd1,
        0x32
    };
    static const unsigned char want_rx[P384_FIELD_BYTES] = {
        0xd4, 0xaa, 0xb5, 0xd0, 0x93, 0x08, 0x5a, 0x1c, 0xac, 0x66, 0x6a, 0xf4, 0xe0, 0xd8, 0x04, 0x80,
        0x73, 0xbc, 0x2e, 0x23, 0xe3, 0xf2, 0x29, 0xa2, 0x7d, 0x39, 0x03, 0x96, 0xa6, 0xff, 0xb9, 0x9e,
        0x52, 0x20, 0x5d, 0x33, 0x3f, 0x3f, 0xb7, 0xd8, 0x17, 0x4b, 0x27, 0x1e, 0x37, 0xfc, 0xf3, 0x3d
    };
    static const unsigned char want_s[P384_FIELD_BYTES] = {
        0xa5, 0x90, 0x1d, 0xe6, 0x26, 0x94, 0xff, 0xf4, 0xdd, 0x1a, 0x77, 0x56, 0xdc, 0x6b, 0x3a, 0x3b,
        0x9f, 0x8f, 0x27, 0x2a, 0x3d, 0xa8, 0xb7, 0x3b, 0x79, 0x9b, 0x6f, 0xb4, 0xe4, 0xb2, 0x16, 0x2d,
        0x6c, 0xa8, 0x9f, 0x06, 0x37, 0x0a, 0x2a, 0x45, 0x5f, 0x64, 0x91, 0x9f, 0x2f, 0x34, 0x69, 0x83
    };
    static const unsigned char want_e[P384_FIELD_BYTES] = {
        0x11, 0x30, 0x4f, 0x6e, 0x8d, 0xac, 0xcb, 0xea, 0x09, 0x28, 0x47, 0x66, 0x85, 0xa4, 0xc3, 0xe2,
        0x01, 0x20, 0x3f, 0x5e, 0x7d, 0x9c, 0xbb, 0xda, 0xf9, 0x18, 0x37, 0x56, 0x75, 0x94, 0xb3, 0xd2,
        0xf1, 0x10, 0x2f, 0x4e, 0x6d, 0x8c, 0xab, 0xca, 0xe9, 0x08, 0x27, 0x46, 0x65, 0x84, 0xa3, 0xc2
    };
    BIGNUM *d = BN_new(), *k = BN_new(), *e = BN_new(), *s = BN_new(), *rx = BN_new(), *ry = BN_new();
    EC_POINT *pub = EC_POINT_new(group), *r = EC_POINT_new(group);
    unsigned char pub_b[P384_COMPRESSED_BYTES], rx_b[P384_FIELD_BYTES], s_b[P384_FIELD_BYTES], e_b[P384_FIELD_BYTES];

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
    bn_to_48(rx, rx_b); bn_to_48(s, s_b); bn_to_48(e, e_b);

    if (memcmp(pub_b, want_pub, sizeof(pub_b)) != 0 ||
        memcmp(rx_b, want_rx, sizeof(rx_b)) != 0 ||
        memcmp(s_b, want_s, sizeof(s_b)) != 0 ||
        memcmp(e_b, want_e, sizeof(e_b)) != 0)
        fail("bench vector disagrees with p521_bench.c -DBENCH_CURVE=384 formula", -1);
    check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "bench vector verify", -1, ctx);

    /* Flip every single bit of s, rx, e, and compressed pubkey. */
    for (int bit = 0; bit < P384_FIELD_BYTES * 8; ++bit) {
        unsigned char ms[P384_FIELD_BYTES], mrx[P384_FIELD_BYTES], me[P384_FIELD_BYTES];
        memcpy(ms, s_b, sizeof(ms)); ms[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, pub_b, rx_b, ms, e_b, 0, "all-bits s flip", bit, ctx);
        memcpy(mrx, rx_b, sizeof(mrx)); mrx[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, pub_b, mrx, s_b, e_b, 0, "all-bits rx flip", bit, ctx);
        memcpy(me, e_b, sizeof(me)); me[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, pub_b, rx_b, s_b, me, 0, "all-bits e flip", bit, ctx);
    }
    for (int bit = 0; bit < P384_COMPRESSED_BYTES * 8; ++bit) {
        unsigned char mp[P384_COMPRESSED_BYTES];
        memcpy(mp, pub_b, sizeof(mp)); mp[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        check_agree(group, p, order, mp, rx_b, s_b, e_b, 0, "all-bits pub flip", bit, ctx);
    }

    BN_free(d); BN_free(k); BN_free(e); BN_free(s); BN_free(rx); BN_free(ry);
    EC_POINT_free(pub); EC_POINT_free(r);
}

static void rand_scalar_nz(rng_t *rng, BIGNUM *out, const BIGNUM *order) {
    unsigned char buf[P384_FIELD_BYTES];
    do {
        rng_bytes(rng, buf, sizeof(buf));
        BN_bin2bn(buf, P384_FIELD_BYTES, out);
    } while (BN_is_zero(out) || BN_cmp(out, order) >= 0);
}

static void sign_case(const EC_GROUP *group, const BIGNUM *order,
                      const BIGNUM *d, const BIGNUM *k_in, const BIGNUM *e, int force_odd_y,
                      unsigned char pub_b[P384_COMPRESSED_BYTES],
                      unsigned char rx_b[P384_FIELD_BYTES],
                      unsigned char s_b[P384_FIELD_BYTES],
                      unsigned char e_b[P384_FIELD_BYTES],
                      BN_CTX *ctx) {
    EC_POINT *pub = EC_POINT_new(group), *r = EC_POINT_new(group);
    BIGNUM *k = BN_dup(k_in), *s = BN_new(), *rx = BN_new(), *ry = BN_new();
    EC_POINT_mul(group, pub, d, NULL, NULL, ctx);
    EC_POINT_point2oct(group, pub, POINT_CONVERSION_COMPRESSED, pub_b, P384_COMPRESSED_BYTES, ctx);
    EC_POINT_mul(group, r, k, NULL, NULL, ctx);
    EC_POINT_get_affine_coordinates(group, r, rx, ry, ctx);
    if ((BN_is_odd(ry) != 0) != (force_odd_y != 0))
        BN_sub(k, order, k);
    BN_mod_mul(s, e, d, order, ctx);
    BN_mod_add(s, s, k, order, ctx);
    bn_to_48(rx, rx_b); bn_to_48(s, s_b); bn_to_48(e, e_b);
    EC_POINT_free(pub); EC_POINT_free(r);
    BN_free(k); BN_free(s); BN_free(rx); BN_free(ry);
}

static size_t test_edge_and_collision_signatures(const EC_GROUP *group, const BIGNUM *p,
                                                 const BIGNUM *order, BN_CTX *ctx) {
    size_t checks = 0;
    rng_t rng;
    rng_seed(&rng, 0x384ed9eULL);
    BIGNUM *d = BN_new(), *k = BN_new(), *e = BN_new(), *s = BN_new(), *tmp = BN_new();
    BIGNUM *two192 = BN_new();
    BN_one(two192); BN_lshift(two192, two192, 192);
    unsigned char pub_b[P384_COMPRESSED_BYTES], rx_b[P384_FIELD_BYTES], s_b[P384_FIELD_BYTES], e_b[P384_FIELD_BYTES];
    unsigned char zero[P384_FIELD_BYTES];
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

    /* s >= n, e >= n, rx >= p, and s + n / e + n when fitting in 48 bytes. */
    rand_scalar_nz(&rng, d, order);
    rand_scalar_nz(&rng, k, order);
    rand_scalar_nz(&rng, e, order);
    sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
    BIGNUM *bad_vals[5];
    for (int i = 0; i < 5; ++i) bad_vals[i] = BN_new();
    BN_copy(bad_vals[0], order);
    BN_copy(bad_vals[1], order); BN_add_word(bad_vals[1], 1);
    BN_copy(bad_vals[2], p);
    BN_copy(bad_vals[3], p); BN_add_word(bad_vals[3], 1);
    unsigned char allff[P384_FIELD_BYTES];
    memset(allff, 0xff, sizeof(allff));
    BN_bin2bn(allff, P384_FIELD_BYTES, bad_vals[4]);
    for (int i = 0; i < 5; ++i) {
        unsigned char bb[P384_FIELD_BYTES];
        bn_to_48(bad_vals[i], bb);
        check_agree(group, p, order, pub_b, rx_b, bb, e_b, 0, "s >= n accepted", i, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, bb, 0, "e >= n accepted", i, ctx);
        if (i >= 2) {
            check_agree(group, p, order, pub_b, bb, s_b, e_b, 0, "rx >= p accepted", i, ctx);
            checks++;
        }
        checks += 2;
    }
    for (int i = 0; i < 5; ++i) BN_free(bad_vals[i]);

    /* Small valid s and e so s + n < 2^384 and e + n < 2^384. */
    BN_set_word(d, 1); BN_set_word(k, 2); BN_set_word(e, 3);
    sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
    unsigned char plus_b[P384_FIELD_BYTES];
    BN_bin2bn(e_b, P384_FIELD_BYTES, tmp); BN_add(tmp, tmp, order); bn_to_48(tmp, plus_b);
    check_agree(group, p, order, pub_b, rx_b, s_b, plus_b, 0, "e + n accepted", -1, ctx);
    BN_bin2bn(s_b, P384_FIELD_BYTES, tmp);
    if (BN_add(tmp, tmp, order) && BN_num_bytes(tmp) <= P384_FIELD_BYTES) {
        bn_to_48(tmp, plus_b);
        check_agree(group, p, order, pub_b, rx_b, plus_b, e_b, 0, "s + n accepted", -1, ctx);
        checks++;
    }
    BN_set_word(d, 1); BN_set_word(k, 1); BN_set_word(e, 0);
    /* Pick a small k with even R.y so s = k and s + n < 2^384. */
    EC_POINT *pt = EC_POINT_new(group);
    BIGNUM *px = BN_new(), *py = BN_new();
    for (BN_ULONG kv = 1; kv < 100; ++kv) {
        BN_set_word(k, kv);
        EC_POINT_mul(group, pt, k, NULL, NULL, ctx);
        EC_POINT_get_affine_coordinates(group, pt, px, py, ctx);
        if (!BN_is_odd(py)) break;
    }
    sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
    check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "small even-y s rejected", -1, ctx);
    BN_add(tmp, k, order); bn_to_48(tmp, plus_b);
    check_agree(group, p, order, pub_b, rx_b, plus_b, e_b, 0, "small s + n accepted", -1, ctx);
    checks += 3;

    /* Off-curve and non-canonical raw p384_ge passed to p384_schnorr_core_verify. */
    p384_ge pub_ge, bad_ge;
    if (!p384_parse_compressed(&pub_ge, pub_b)) fail("parse valid pub failed", -1);
    memset(&bad_ge, 0, sizeof(bad_ge));
    if (p384_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (0, 0)", -1);
    bad_ge.y.v[0] = 1;
    if (p384_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (0, 1)", -1);
    bad_ge = pub_ge; bad_ge.y.v[0] ^= 1;
    if (p384_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (Px, Py^1)", -1);
    bad_ge = pub_ge; bad_ge.x.v[0] ^= 1;
    if (p384_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted (Px^1, Py)", -1);
    for (int i = 0; i < 8; ++i) bad_ge.x.v[i] = bad_ge.y.v[i] = INT64_MAX;
    if (p384_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted INT64_MAX pub", -1);
    bad_ge = pub_ge;
    bad_ge.x.v[0] -= 1LL << 48; bad_ge.x.v[1] += 1;
    if (p384_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted negative-limb non-canonical pub", -1);
    bad_ge = pub_ge;
    static const int64_t P8_chk[8] = {
        0x0000ffffffffLL, 0x000000000000LL, 0xfffeffffffffLL, 0xffffffffffffLL,
        0xffffffffffffLL, 0xffffffffffffLL, 0xffffffffffffLL, 0xffffffffffffLL
    };
    memcpy(bad_ge.x.v, P8_chk, sizeof(P8_chk));
    if (p384_schnorr_core_verify(&bad_ge, rx_b, s_b, e_b)) fail("accepted x == p pub", -1);
    checks += 7;

    /* Point at infinity: s = e = 0, and s = e*d mod n. */
    check_agree(group, p, order, pub_b, rx_b, zero, zero, 0, "s=0 e=0 accepted", 0, ctx);
    check_agree(group, p, order, pub_b, zero, zero, zero, 0, "s=0 e=0 rx=0 accepted", 1, ctx);
    checks += 2;
    for (int i = 0; i < 50; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, e, order);
        BN_mod_mul(s, e, d, order, ctx);
        EC_POINT_mul(group, pt, d, NULL, NULL, ctx);
        EC_POINT_point2oct(group, pt, POINT_CONVERSION_COMPRESSED, pub_b, sizeof(pub_b), ctx);
        bn_to_48(s, s_b); bn_to_48(e, e_b);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "s*G - e*P = inf accepted", i, ctx);
        checks++;
    }

    /* e = 0 edge cases. */
    BN_zero(e);
    for (int i = 0; i < 50; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, k, order);
        sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "valid e=0 rejected", i, ctx);
        rx_b[47] ^= 1;
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "bad rx e=0 accepted", i, ctx);
        sign_case(group, order, d, k, e, 1, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "odd-y e=0 accepted", i, ctx);
        checks += 3;
    }

    /* s = 0 edge cases (valid even-y R = -e*P, odd-y, mismatched rx). */
    EC_POINT *r = EC_POINT_new(group);
    BIGNUM *nege = BN_new();
    for (int i = 0; i < 50; ++i) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, e, order);
        BN_sub(nege, order, e);
        EC_POINT_mul(group, pt, d, NULL, NULL, ctx);
        EC_POINT_mul(group, r, NULL, pt, nege, ctx);
        EC_POINT_get_affine_coordinates(group, r, px, py, ctx);
        if (BN_is_odd(py)) {
            BN_copy(tmp, e); BN_copy(e, nege); BN_copy(nege, tmp);
        }
        EC_POINT_point2oct(group, pt, POINT_CONVERSION_COMPRESSED, pub_b, sizeof(pub_b), ctx);
        bn_to_48(px, rx_b); bn_to_48(e, e_b);
        check_agree(group, p, order, pub_b, rx_b, zero, e_b, 1, "valid s=0 rejected", i, ctx);
        bn_to_48(nege, e_b);
        check_agree(group, p, order, pub_b, rx_b, zero, e_b, 0, "odd-y s=0 accepted", i, ctx);
        rx_b[47] ^= 1;
        check_agree(group, p, order, pub_b, rx_b, zero, e_b, 0, "bad rx s=0 accepted", i, ctx);
        checks += 3;
    }

    /* Table collision signatures: R = +-P and R = +-j*P for j = 1..33. */
    for (int j = 1; j <= 33; ++j) {
        for (int trial = 0; trial < 4; ++trial) {
            rand_scalar_nz(&rng, d, order);
            if (trial == 0) rand_scalar_nz(&rng, e, order);
            else if (trial == 1) BN_set_word(e, (BN_ULONG)j);
            else if (trial == 2) { BN_copy(e, order); BN_sub_word(e, (BN_ULONG)j); }
            else BN_set_word(e, 1);
            BN_copy(k, d); BN_mul_word(k, (BN_ULONG)j); BN_nnmod(k, k, order, ctx);
            sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "R = +-j*P valid", j * 10 + trial, ctx);
            sign_case(group, order, d, k, e, 1, pub_b, rx_b, s_b, e_b, ctx);
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "R = +-j*P odd-y", j * 10 + trial, ctx);
            checks += 2;
        }
    }

    /* Table collision signatures: R = +-j*G and R = +-j*(2^192*G). */
    for (int j = 1; j <= 65; ++j) {
        rand_scalar_nz(&rng, d, order);
        rand_scalar_nz(&rng, e, order);
        BN_set_word(k, (BN_ULONG)j);
        sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "R = +-j*G valid", j, ctx);
        BN_mod_mul(k, k, two192, order, ctx);
        sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "R = +-j*G2 valid", j, ctx);
        /* Also set P = j*G and P = j*G2 to collide G/G2/P/R tables simultaneously. */
        BN_set_word(d, (BN_ULONG)j);
        BN_set_word(k, (BN_ULONG)((j * 5) % 65 + 1));
        sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "P=j*G R=m*G valid", j, ctx);
        BN_mod_mul(d, d, two192, order, ctx);
        sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
        check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "P=j*G2 R=m*G valid", j, ctx);
        checks += 4;
    }

    /* Special intermediate-cancellation cases with e in {1, 2, n-1, n-2, 2^192, 2^192 +- 1}. */
    const int e_offsets[] = {-1, 0, 1};
    for (int d_mode = 0; d_mode < 6; ++d_mode) {
        if (d_mode < 3) BN_set_word(d, (BN_ULONG)(d_mode + 1));
        else { BN_set_word(d, (BN_ULONG)(d_mode - 2)); BN_mod_mul(d, d, two192, order, ctx); }
        for (int k_mul = 1; k_mul <= 8; ++k_mul) {
            BN_set_word(k, (BN_ULONG)k_mul);
            if (k_mul > 4) BN_mod_mul(k, k, two192, order, ctx);
            for (int oi = 0; oi < 3; ++oi) {
                BN_copy(e, two192);
                if (e_offsets[oi] < 0) BN_sub_word(e, 1);
                if (e_offsets[oi] > 0) BN_add_word(e, 1);
                sign_case(group, order, d, k, e, 0, pub_b, rx_b, s_b, e_b, ctx);
                check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "G2 cancellation valid", d_mode * 100 + k_mul, ctx);
                checks++;
            }
        }
    }

    /* Brute-force small keys d in [1..12], small k in [1..12], small e in [0..12] and [n-4..n-1]. */
    EC_POINT *small_pts[13];
    unsigned char small_pub[13][P384_COMPRESSED_BYTES];
    unsigned char small_rx[13][P384_FIELD_BYTES];
    int small_odd[13];
    for (int i = 1; i <= 12; ++i) {
        small_pts[i] = EC_POINT_new(group);
        BN_set_word(tmp, (BN_ULONG)i);
        EC_POINT_mul(group, small_pts[i], tmp, NULL, NULL, ctx);
        EC_POINT_point2oct(group, small_pts[i], POINT_CONVERSION_COMPRESSED, small_pub[i], P384_COMPRESSED_BYTES, ctx);
        EC_POINT_get_affine_coordinates(group, small_pts[i], px, py, ctx);
        bn_to_48(px, small_rx[i]);
        small_odd[i] = BN_is_odd(py) ? 1 : 0;
    }
    BIGNUM *bf_e[17];
    for (int i = 0; i <= 12; ++i) { bf_e[i] = BN_new(); BN_set_word(bf_e[i], (BN_ULONG)i); }
    for (int i = 0; i < 4; ++i) { bf_e[13 + i] = BN_dup(order); BN_sub_word(bf_e[13 + i], (BN_ULONG)(i + 1)); }
    for (int di = 1; di <= 12; ++di) {
        BN_set_word(d, (BN_ULONG)di);
        for (int ki = 1; ki <= 12; ++ki) {
            BN_set_word(k, (BN_ULONG)ki);
            if (small_odd[ki]) BN_sub(k, order, k);
            for (int ei = 0; ei < 17; ++ei) {
                BN_mod_mul(s, bf_e[ei], d, order, ctx);
                BN_mod_add(s, s, k, order, ctx);
                bn_to_48(s, s_b);
                bn_to_48(bf_e[ei], e_b);
                int got = p384_schnorr_verify_compressed(small_pub[di], small_rx[ki], s_b, e_b);
                if (got != 1)
                    fail("brute-force valid small scalar rejected", (di * 100 + ki) * 100 + ei);
                /* Also flip nonce sign to test odd-y rejection. */
                BN_mod_mul(s, bf_e[ei], d, order, ctx);
                BN_mod_sub(s, s, k, order, ctx);
                bn_to_48(s, s_b);
                got = p384_schnorr_verify_compressed(small_pub[di], small_rx[ki], s_b, e_b);
                if (got != 0)
                    fail("brute-force odd-y small scalar accepted", (di * 100 + ki) * 100 + ei);
                checks += 2;
            }
        }
    }
    for (int i = 1; i <= 12; ++i) EC_POINT_free(small_pts[i]);
    for (int i = 0; i < 17; ++i) BN_free(bf_e[i]);

    /* Extreme special challenges (Fibonacci, near 2^192, near n). */
    BIGNUM *f0 = BN_new(), *f1 = BN_new(), *f2 = BN_new();
    BN_one(f0); BN_set_word(f1, 2);
    int step = 0;
    while (1) {
        BN_add(f2, f0, f1);
        if (BN_cmp(f2, order) >= 0) break;
        if (step % 25 == 0 || BN_num_bits(f2) >= 380) {
            rand_scalar_nz(&rng, d, order);
            rand_scalar_nz(&rng, k, order);
            sign_case(group, order, d, k, f2, 0, pub_b, rx_b, s_b, e_b, ctx);
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 1, "Fibonacci e valid", step, ctx);
            s_b[47] ^= 1;
            check_agree(group, p, order, pub_b, rx_b, s_b, e_b, 0, "Fibonacci e mutated", step, ctx);
            checks += 2;
        }
        BN_copy(f0, f1); BN_copy(f1, f2);
        step++;
    }
    BN_free(f0); BN_free(f1); BN_free(f2);
    EC_POINT_free(pt); EC_POINT_free(r);
    BN_free(px); BN_free(py); BN_free(nege);
    BN_free(d); BN_free(k); BN_free(e); BN_free(s); BN_free(tmp); BN_free(two192);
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
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp384r1);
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
    unsigned char pub_b[P384_COMPRESSED_BYTES], rx_b[P384_FIELD_BYTES];
    unsigned char s_b[P384_FIELD_BYTES], e_b[P384_FIELD_BYTES];

    rng_t rng;
    rng_seed(&rng, 0x2026121000000384ULL ^ ((uint64_t)(arg->tid + 1) * 0x9e3779b97f4a7c15ULL));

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
        bn_to_48(rx, rx_b);
        bn_to_48(s, s_b);
        bn_to_48(e, e_b);

        p384_ge fast_pub;
        if (!p384_parse_compressed(&fast_pub, pub_b))
            fail("valid compressed pubkey rejected", gidx);
        check_fe_eq_bn(&fast_pub.x, px, "pubkey x mismatch", gidx);
        check_fe_eq_bn(&fast_pub.y, py, "pubkey y mismatch", gidx);

        int fast_ok = p384_schnorr_core_verify(&fast_pub, rx_b, s_b, e_b);
        BN_sub(nege, order, e);
        int ossl_ok = oracle_sum(group, chk, s, pub, nege, ctx) &&
                      !EC_POINT_is_at_infinity(group, chk) &&
                      EC_POINT_get_affine_coordinates(group, chk, px, py, ctx) == 1 &&
                      BN_cmp(px, rx) == 0 && !BN_is_odd(py);
        if (!fast_ok || fast_ok != ossl_ok)
            fail("valid random triple rejected or disagreed with OpenSSL", gidx);

        unsigned char mpub[P384_COMPRESSED_BYTES], mrx[P384_FIELD_BYTES];
        unsigned char ms[P384_FIELD_BYTES], me[P384_FIELD_BYTES];
        memcpy(mpub, pub_b, sizeof(mpub));
        memcpy(mrx, rx_b, sizeof(mrx));
        memcpy(ms, s_b, sizeof(ms));
        memcpy(me, e_b, sizeof(me));
        uint64_t rbits = rng_u64(&rng);
        int kind = (int)(rbits & 3);
        int bit = (int)((rbits >> 2) % (kind == 3 ? P384_COMPRESSED_BYTES * 8 : P384_FIELD_BYTES * 8));
        if (kind == 0) ms[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        else if (kind == 1) mrx[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        else if (kind == 2) me[bit >> 3] ^= (unsigned char)(1u << (bit & 7));
        else mpub[bit >> 3] ^= (unsigned char)(1u << (bit & 7));

        int mfast = p384_schnorr_verify_compressed(mpub, mrx, ms, me);
        int mossl = 0;
        if ((mpub[0] == 0x02 || mpub[0] == 0x03) &&
            EC_POINT_oct2point(group, pub, mpub, sizeof(mpub), ctx) == 1) {
            BN_bin2bn(mrx, P384_FIELD_BYTES, rx);
            BN_bin2bn(ms, P384_FIELD_BYTES, s);
            BN_bin2bn(me, P384_FIELD_BYTES, e);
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

    p384_fast_init();
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp384r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new(), *order = BN_new();
    if (!group || !ctx || !EC_GROUP_get_curve(group, p, a, b, ctx) ||
        !EC_GROUP_get_order(group, order, ctx))
        fail("OpenSSL init failed", -1);

    size_t field_checks = test_field_layer(p, ctx);
    size_t decomp_checks = test_scalar_decompose(order, ctx);
    size_t parse_checks = test_parse_compressed(group, p, ctx);
    test_bench_vector(group, p, order, ctx);
    size_t edge_checks = test_edge_and_collision_signatures(group, p, order, ctx);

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

    printf("PASS (%s): field_checks=%zu decomp_checks=%zu parse_checks=%zu all_bit_flips=%d "
           "edge_collision_checks=%zu random_valid=%ld random_mutated=%ld\n",
           p384_fast_version(), field_checks, decomp_checks, parse_checks,
           P384_FIELD_BYTES * 8 * 3 + P384_COMPRESSED_BYTES * 8,
           edge_checks, total, mutated_total);

    BN_free(p); BN_free(a); BN_free(b); BN_free(order);
    BN_CTX_free(ctx); EC_GROUP_free(group);
    return 0;
}
