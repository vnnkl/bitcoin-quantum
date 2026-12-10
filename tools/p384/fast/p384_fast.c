/*
 * Variable-time P-384 (secp384r1) Schnorr-core verifier.
 *
 * Portable 64-bit C core using signed radix-2^48 (8x48) field arithmetic mod
 * p = 2^384 - 2^128 - 2^96 + 2^32 - 1 (where B = 2^48 gives the Solinas fold
 * B^8 == 1 - 2^32 + B^2 + 2^32*B^2 mod p, with carry-free, bias-free addition
 * and subtraction), 1-level 4x4 Karatsuba multiplication and squaring with
 * single-round parallel carry propagation, a 381S + 13M addition chain for
 * sqrt(a) = a^((p + 1) / 4), variable-time 62-step Bernstein-Yang modular
 * inversion on signed radix-2^62 limbs (using -p^-1 mod 2^62 = 2^32 + 1),
 * Antipa et al. (2005) half-size scalar decomposition with 63-bit interval
 * Lehmer acceleration, and batched Meloni co-Z affine odd-multiples tables for
 * a 192-bit 4-term Strauss-Shamir MSM.
 */
#include "p384_fast.h"

#include <pthread.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define P384_INLINE static __attribute__((always_inline)) inline
#define P384_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define P384_ALIGN128 __attribute__((aligned(128)))
#else
#define P384_INLINE static inline
#define P384_UNLIKELY(x) (x)
#define P384_ALIGN128
#endif

#if !defined(__SIZEOF_INT128__) || defined(P384_NO_INT128)
#error "tools/p384/fast requires 128-bit integer support (__int128)"
#endif

__extension__ typedef unsigned __int128 p384_u128;
__extension__ typedef __int128 p384_i128;

#define P384_M48 0x0000ffffffffffffLL
#define P384_M16 0x000000000000ffffLL

P384_INLINE int64_t asr64(int64_t x, unsigned s) {
#if defined(__GNUC__) || defined(__clang__)
    return x >> s;
#else
    return x < 0 ? ~((~x) >> s) : (x >> s);
#endif
}

P384_INLINE p384_i128 asr128(p384_i128 x, unsigned s) {
#if defined(__GNUC__) || defined(__clang__)
    return x >> s;
#else
    return x < 0 ? ~((~x) >> s) : (x >> s);
#endif
}

P384_INLINE int64_t shl64_s(int64_t x, unsigned s) {
    return (int64_t)((uint64_t)x << s);
}

P384_INLINE p384_i128 shl128_s(p384_i128 x, unsigned s) {
    return (p384_i128)((p384_u128)x << s);
}

/* Field modulus p = 2^384 - 2^128 - 2^96 + 2^32 - 1 in 8x48 signed limbs and 6x64 limbs. */
static const int64_t P384_P8[8] = {
    0x0000ffffffffLL, 0x000000000000LL, 0xfffeffffffffLL, 0xffffffffffffLL,
    0xffffffffffffLL, 0xffffffffffffLL, 0xffffffffffffLL, 0xffffffffffffLL
};
static const uint64_t P384_P64[6] = {
    0x00000000ffffffffULL, 0xffffffff00000000ULL, 0xfffffffffffffffeULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL
};

/* Curve parameter b, base point G, and G2 = 2^192 * G in radix-2^48. */
static const p384_fe P384_B = {{
    0xc8edd3ec2aefLL, 0x8a2ed19d2a85LL, 0x875ac656398dLL, 0x0314088f5013LL,
    0x9c6efe814112LL, 0xe3f82d19181dLL, 0xe7e4988e056bLL, 0xb3312fa7e23eLL
}};

static const p384_ge P384_G = {
    {{
        0x5e3872760ab7LL, 0xbf55296c3a54LL, 0x2a385502f25dLL, 0x59f741e08254LL,
        0x3b628ba79b98LL, 0xf320ad746e1dLL, 0x05378eb1c71eLL, 0xaa87ca22be8bLL
    }},
    {{
        0x1d7c90ea0e5fLL, 0x1d7e819d7a43LL, 0xb8c00a60b1ceLL, 0xe9da3113b5f0LL,
        0x1dbd289a147cLL, 0x9292dc29f8f4LL, 0x2c6f5d9e98bfLL, 0x3617de4a9626LL
    }}
};

static const p384_ge P384_G2 = {
    {{
        0xb09aaa03bd53LL, 0xa4f52d78a628LL, 0xddeaba065458LL, 0xdb2987894d10LL,
        0x31af8a3e297dLL, 0x06421279b42aLL, 0x19c440f7f9e7LL, 0xc19e0b4c8001LL
    }},
    {{
        0x0fc5e6c88c41LL, 0xe639d858822dLL, 0xebf2af68aa6dLL, 0xc1c7cad135f6LL,
        0x30eae3567af9LL, 0x1f5b77f6577aLL, 0xb301e5a0191dLL, 0x16f3fdbf0356LL
    }}
};

/* Group order n in little-endian 64-bit limbs, and 2^384 - n (190 bits). */
static const uint64_t P384_N[6] = {
    0xecec196accc52973ULL, 0x581a0db248b0a77aULL, 0xc7634d81f4372ddfULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL
};
static const uint64_t P384_NC[3] = {
    0x1313e695333ad68dULL, 0xa7e5f24db74f5885ULL, 0x389cb27e0bc8d220ULL
};

P384_INLINE uint64_t load_be64(const unsigned char p[8]) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

P384_INLINE void store_be64(unsigned char p[8], uint64_t v) {
    p[0] = (unsigned char)(v >> 56);
    p[1] = (unsigned char)(v >> 48);
    p[2] = (unsigned char)(v >> 40);
    p[3] = (unsigned char)(v >> 32);
    p[4] = (unsigned char)(v >> 24);
    p[5] = (unsigned char)(v >> 16);
    p[6] = (unsigned char)(v >> 8);
    p[7] = (unsigned char)v;
}

static inline int limbs6_gte(const uint64_t a[6], const uint64_t b[6]) {
    for (int i = 5; i >= 0; --i) {
        if (a[i] != b[i])
            return a[i] > b[i];
    }
    return 1;
}

static inline int limbs8_gte(const int64_t a[8], const int64_t b[8]) {
    for (int i = 7; i >= 0; --i) {
        if (a[i] != b[i])
            return a[i] > b[i];
    }
    return 1;
}

/*
 * Single-pass parallel signed carry propagation mod p (safe for arbitrary int64_t limbs,
 * including INT64_MIN and INT64_MAX: |c7| <= 2^15 so |c7 << 32| <= 2^47).
 * If |v[i]| <= 16*2^48 on entry, outputs satisfy |v[i]| <= 1.0005*2^48.
 */
P384_INLINE void fe_reduce_par(p384_fe *r) {
    int64_t v0 = r->v[0], v1 = r->v[1], v2 = r->v[2], v3 = r->v[3];
    int64_t v4 = r->v[4], v5 = r->v[5], v6 = r->v[6], v7 = r->v[7];
    int64_t c0 = asr64(v0, 48), c1 = asr64(v1, 48), c2 = asr64(v2, 48), c3 = asr64(v3, 48);
    int64_t c4 = asr64(v4, 48), c5 = asr64(v5, 48), c6 = asr64(v6, 48), c7 = asr64(v7, 48);
    int64_t c7_32 = shl64_s(c7, 32);
    r->v[0] = (v0 & P384_M48) + c7 - c7_32;
    r->v[1] = (v1 & P384_M48) + c0;
    r->v[2] = (v2 & P384_M48) + c1 + c7 + c7_32;
    r->v[3] = (v3 & P384_M48) + c2;
    r->v[4] = (v4 & P384_M48) + c3;
    r->v[5] = (v5 & P384_M48) + c4;
    r->v[6] = (v6 & P384_M48) + c5;
    r->v[7] = (v7 & P384_M48) + c6;
}

/* Reduce arbitrary int64_t limbs so |v[i]| <= 2^48 + 2^34. */
static inline void fe_reduce_full(p384_fe *r) {
    fe_reduce_par(r);
    fe_reduce_par(r);
}

/* Reduce arbitrary int64_t limbs to canonical [0, p - 1] with 0 <= v[i] < 2^48. */
static void fe_normalize_inner(p384_fe *r) {
    fe_reduce_full(r);
    int64_t c = 0;
    for (int i = 0; i < 7; ++i) {
        int64_t t = r->v[i] + c;
        r->v[i] = t & P384_M48;
        c = asr64(t, 48);
    }
    r->v[7] += c;

    while (r->v[7] < 0) {
        int64_t carry = 0;
        for (int i = 0; i < 7; ++i) {
            int64_t t = r->v[i] + P384_P8[i] + carry;
            r->v[i] = t & P384_M48;
            carry = asr64(t, 48);
        }
        r->v[7] += P384_P8[7] + carry;
    }
    while (limbs8_gte(r->v, P384_P8)) {
        int64_t borrow = 0;
        for (int i = 0; i < 7; ++i) {
            int64_t t = r->v[i] - P384_P8[i] + borrow;
            r->v[i] = t & P384_M48;
            borrow = asr64(t, 48);
        }
        r->v[7] += -P384_P8[7] + borrow;
    }
}

P384_INLINE void fe_set_one(p384_fe *r) {
    r->v[0] = 1; r->v[1] = 0; r->v[2] = 0; r->v[3] = 0;
    r->v[4] = 0; r->v[5] = 0; r->v[6] = 0; r->v[7] = 0;
}

P384_INLINE void fe_add_raw(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    for (int i = 0; i < 8; ++i)
        r->v[i] = a->v[i] + b->v[i];
}

P384_INLINE void fe_sub_raw(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    for (int i = 0; i < 8; ++i)
        r->v[i] = a->v[i] - b->v[i];
}

P384_INLINE void fe_neg_raw(p384_fe *r, const p384_fe *a) {
    for (int i = 0; i < 8; ++i)
        r->v[i] = -a->v[i];
}

P384_INLINE void fe_scale(p384_fe *r, const p384_fe *a, int64_t k) {
    for (int i = 0; i < 8; ++i)
        r->v[i] = a->v[i] * k;
}

static inline int fe_is_zero_full(const p384_fe *a) {
    p384_fe t = *a;
    fe_normalize_inner(&t);
    return (t.v[0] | t.v[1] | t.v[2] | t.v[3] | t.v[4] | t.v[5] | t.v[6] | t.v[7]) == 0;
}

/* Fast zero test when |a->v[i]| <= 63 * 2^48 (since p == -1 mod 2^32). */
P384_INLINE int fe_is_zero_small(const p384_fe *a) {
    if ((((uint64_t)a->v[0] + 64ULL) & 0xffffffffULL) > 128ULL)
        return 0;
    return fe_is_zero_full(a);
}

/*
 * Fold a 16-limb signed radix-2^48 sum (w[0..7] + B^8 * h[0..7], B = 2^48)
 * modulo p using B^8 == 1 - 2^32 + B^2 + 2^32*B^2, with one parallel carry round.
 *
 * Precondition: input field elements to 4x4 streaming Karatsuba satisfy
 * |a.v[i]| <= ma*2^48, |b.v[i]| <= mb*2^48 with ma*mb <= 128 (so intermediate
 * signed 64-bit sums stay below 2^62).
 * Postcondition: |r.v[i]| <= 1.25 * 2^48 (and <= 1.06 * 2^48 for ma*mb <= 45).
 */
P384_INLINE void fe_reduce_wh(p384_fe *r,
                              int64_t w0, int64_t w1, int64_t w2, int64_t w3,
                              int64_t w4, int64_t w5, int64_t w6, int64_t w7,
                              int64_t h0, int64_t h1, int64_t h2, int64_t h3,
                              int64_t h4, int64_t h5, int64_t h6, int64_t h7) {
    int64_t l5 = shl64_s(h5 & P384_M16, 32), u5 = asr64(h5, 16);
    int64_t l6 = shl64_s(h6 & P384_M16, 32), u6 = asr64(h6, 16);
    int64_t l7 = shl64_s(h7 & P384_M16, 32), u7 = asr64(h7, 16);

    /* Fold degree >= 8 overflow of H * (1 - 2^32 + B^2 + 2^32*B^2) back into h0..h2. */
    h0 = h0 + h6 + u5 + l6 - u7;
    h1 = h1 + h7 + u6 + l7;
    h2 = h2 + u7;

    int64_t m0 = shl64_s(h0 & P384_M16, 32);
    int64_t m1 = shl64_s(h1 & P384_M16, 32) + asr64(h0, 16);
    int64_t m2 = shl64_s(h2 & P384_M16, 32) + asr64(h1, 16);
    int64_t m3 = shl64_s(h3 & P384_M16, 32) + asr64(h2, 16);
    int64_t m4 = shl64_s(h4 & P384_M16, 32) + asr64(h3, 16);
    int64_t m5 = l5 + asr64(h4, 16);
    int64_t m6 = l6 + u5;
    int64_t m7 = l7 + u6;

    int64_t x0 = w0 + h0 - m0;
    int64_t x1 = w1 + h1 - m1;
    int64_t x2 = w2 + h2 - m2 + h0 + m0;
    int64_t x3 = w3 + h3 - m3 + h1 + m1;
    int64_t x4 = w4 + h4 - m4 + h2 + m2;
    int64_t x5 = w5 + h5 - m5 + h3 + m3;
    int64_t x6 = w6 + h6 - m6 + h4 + m4;
    int64_t x7 = w7 + h7 - m7 + h5 + m5;

    int64_t c7 = asr64(x7, 48);
    int64_t c7_32 = shl64_s(c7, 32);
    r->v[0] = (x0 & P384_M48) + c7 - c7_32;
    r->v[1] = (x1 & P384_M48) + asr64(x0, 48);
    r->v[2] = (x2 & P384_M48) + asr64(x1, 48) + c7 + c7_32;
    r->v[3] = (x3 & P384_M48) + asr64(x2, 48);
    r->v[4] = (x4 & P384_M48) + asr64(x3, 48);
    r->v[5] = (x5 & P384_M48) + asr64(x4, 48);
    r->v[6] = (x6 & P384_M48) + asr64(x5, 48);
    r->v[7] = (x7 & P384_M48) + asr64(x6, 48);
}

#define IMUL(x, y) ((p384_i128)(x) * (p384_i128)(y))
#define COL48(o, c, expr) do { \
    p384_i128 _t = (expr); \
    (o) = ((int64_t)_t & P384_M48) + (c); \
    (c) = (int64_t)asr128(_t, 48); \
} while (0)

/* Collapse each 4x4 sub-product (via 2x2 Karatsuba, 12 muls) into 8 int64_t radix-2^48 limbs. */
#define MUL4_48(o0, o1, o2, o3, o4, o5, o6, o7, x0, x1, x2, x3, y0, y1, y2, y3) do { \
    int64_t _sx0 = (x0) + (x2), _sx1 = (x1) + (x3); \
    int64_t _sy0 = (y0) + (y2), _sy1 = (y1) + (y3), _c = 0; \
    p384_i128 _l0 = IMUL(x0, y0), _l1 = IMUL(x0, y1) + IMUL(x1, y0), _l2 = IMUL(x1, y1); \
    p384_i128 _h0 = IMUL(x2, y2), _h1 = IMUL(x2, y3) + IMUL(x3, y2), _h2 = IMUL(x3, y3); \
    COL48(o0, _c, _l0); \
    COL48(o1, _c, _l1); \
    COL48(o2, _c, _l2 + IMUL(_sx0, _sy0) - _l0 - _h0); \
    COL48(o3, _c, IMUL(_sx0, _sy1) + IMUL(_sx1, _sy0) - _l1 - _h1); \
    COL48(o4, _c, _h0 + IMUL(_sx1, _sy1) - _l2 - _h2); \
    COL48(o5, _c, _h1); \
    COL48(o6, _c, _h2); \
    (o7) = _c; \
} while (0)

#define SQR4_48(o0, o1, o2, o3, o4, o5, o6, o7, x0, x1, x2, x3) do { \
    int64_t _d0 = (x0) * 2, _d1 = (x1) * 2, _d2 = (x2) * 2, _c = 0; \
    COL48(o0, _c, IMUL(x0, x0)); \
    COL48(o1, _c, IMUL(_d0, x1)); \
    COL48(o2, _c, IMUL(_d0, x2) + IMUL(x1, x1)); \
    COL48(o3, _c, IMUL(_d0, x3) + IMUL(_d1, x2)); \
    COL48(o4, _c, IMUL(_d1, x3) + IMUL(x2, x2)); \
    COL48(o5, _c, IMUL(_d2, x3)); \
    COL48(o6, _c, IMUL(x3, x3)); \
    (o7) = _c; \
} while (0)

/* 2-level streaming Karatsuba multiply (36 64x64->128 signed muls). Requires ma*mb <= 128. */
P384_INLINE void fe_mul_inner(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    const int64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3];
    const int64_t a4 = a->v[4], a5 = a->v[5], a6 = a->v[6], a7 = a->v[7];
    const int64_t b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3];
    const int64_t b4 = b->v[4], b5 = b->v[5], b6 = b->v[6], b7 = b->v[7];
    int64_t p0, p1, p2, p3, p4, p5, p6, p7;
    int64_t q0, q1, q2, q3, q4, q5, q6, q7;
    int64_t s0, s1, s2, s3, s4, s5, s6, s7;
    MUL4_48(q0, q1, q2, q3, q4, q5, q6, q7, a4, a5, a6, a7, b4, b5, b6, b7);
    MUL4_48(p0, p1, p2, p3, p4, p5, p6, p7, a0, a1, a2, a3, b0, b1, b2, b3);
    int64_t w4 = p4 - p0 - q0, w5 = p5 - p1 - q1, w6 = p6 - p2 - q2, w7 = p7 - p3 - q3;
    int64_t h0 = q0 - p4 - q4, h1 = q1 - p5 - q5, h2 = q2 - p6 - q6, h3 = q3 - p7 - q7;
    MUL4_48(s0, s1, s2, s3, s4, s5, s6, s7,
            a0 + a4, a1 + a5, a2 + a6, a3 + a7,
            b0 + b4, b1 + b5, b2 + b6, b3 + b7);
    fe_reduce_wh(r, p0, p1, p2, p3, w4 + s0, w5 + s1, w6 + s2, w7 + s3,
                 h0 + s4, h1 + s5, h2 + s6, h3 + s7, q4, q5, q6, q7);
}

/* 1-level 4x4 streaming Karatsuba square (30 64x64->128 signed muls). Requires ma <= 11. */
P384_INLINE void fe_sqr_inner(p384_fe *r, const p384_fe *a) {
    const int64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3];
    const int64_t a4 = a->v[4], a5 = a->v[5], a6 = a->v[6], a7 = a->v[7];
    int64_t p0, p1, p2, p3, p4, p5, p6, p7;
    int64_t q0, q1, q2, q3, q4, q5, q6, q7;
    int64_t s0, s1, s2, s3, s4, s5, s6, s7;
    SQR4_48(q0, q1, q2, q3, q4, q5, q6, q7, a4, a5, a6, a7);
    SQR4_48(p0, p1, p2, p3, p4, p5, p6, p7, a0, a1, a2, a3);
    int64_t w4 = p4 - p0 - q0, w5 = p5 - p1 - q1, w6 = p6 - p2 - q2, w7 = p7 - p3 - q3;
    int64_t h0 = q0 - p4 - q4, h1 = q1 - p5 - q5, h2 = q2 - p6 - q6, h3 = q3 - p7 - q7;
    SQR4_48(s0, s1, s2, s3, s4, s5, s6, s7, a0 + a4, a1 + a5, a2 + a6, a3 + a7);
    fe_reduce_wh(r, p0, p1, p2, p3, w4 + s0, w5 + s1, w6 + s2, w7 + s3,
                 h0 + s4, h1 + s5, h2 + s6, h3 + s7, q4, q5, q6, q7);
}

static void fe_sqrn(p384_fe *r, const p384_fe *a, int n) {
    p384_fe t = *a;
    int i = 0;
    for (; i + 1 < n; i += 2) {
        fe_sqr_inner(&t, &t);
        fe_sqr_inner(&t, &t);
    }
    if (i < n)
        fe_sqr_inner(&t, &t);
    *r = t;
}

#undef SQR4_48
#undef MUL4_48
#undef COL48
#undef IMUL

/*
 * For p = 2^384 - 2^128 - 2^96 + 2^32 - 1, p == 3 (mod 4) and
 * (p + 1) / 4 = ((2^255 - 1) * 2^33 + (2^30 - 1) * 4 + 3) * 2^94 + 2^30.
 * Addition chain takes 381 squarings (the minimum for a 382-bit exponent) and 13 multiplies.
 */
static int fe_sqrt_inner(p384_fe *r, const p384_fe *a) {
    p384_fe x2, x3, x6, x12, x15, x30, t, cand, chk;
    fe_sqr_inner(&t, a);          fe_mul_inner(&x2, &t, a);
    fe_sqr_inner(&t, &x2);        fe_mul_inner(&x3, &t, a);
    fe_sqrn(&t, &x3, 3);          fe_mul_inner(&x6, &t, &x3);
    fe_sqrn(&t, &x6, 6);          fe_mul_inner(&x12, &t, &x6);
    fe_sqrn(&t, &x12, 3);         fe_mul_inner(&x15, &t, &x3);
    fe_sqrn(&t, &x15, 15);        fe_mul_inner(&x30, &t, &x15);
    fe_sqrn(&t, &x30, 30);        fe_mul_inner(&t, &t, &x30);   /* x60 */
    fe_sqrn(&cand, &t, 60);       fe_mul_inner(&t, &cand, &t);  /* x120 */
    fe_sqrn(&cand, &t, 120);      fe_mul_inner(&t, &cand, &t);  /* x240 */
    fe_sqrn(&t, &t, 15);          fe_mul_inner(&t, &t, &x15);   /* x255 */
    fe_sqrn(&t, &t, 31);          fe_mul_inner(&t, &t, &x30);
    fe_sqrn(&t, &t, 2);           fe_mul_inner(&t, &t, &x2);
    fe_sqrn(&t, &t, 64);          fe_mul_inner(&t, &t, a);
    fe_sqrn(&cand, &t, 30);

    fe_sqr_inner(&chk, &cand);
    fe_sub_raw(&t, &chk, a);
    if (!fe_is_zero_small(&t))
        return 0;
    fe_normalize_inner(&cand);
    *r = cand;
    return 1;
}

/*
 * Variable-time Bernstein-Yang modular inversion mod p_384 using 62-step
 * transitions on signed radix-2^62 limbs (7 limbs). Exploits
 * -p^-1 mod 2^62 = 2^32 + 1 to divide (d, e) by 2^62 mod p in place.
 */
typedef struct {
    int64_t u, v, q, r;
} by_trans;

static const int64_t P384_P62[7] = {
    0x00000000ffffffffLL, 0x3ffffffc00000000LL, 0x3fffffffffffffefLL,
    0x3fffffffffffffffLL, 0x3fffffffffffffffLL, 0x3fffffffffffffffLL,
    0x0000000000000fffLL
};
#define P384_M62 0x3fffffffffffffffULL
#define P384_P0INV_NEG 0x0000000100000001ULL

static inline int64_t by_divsteps62_var(int64_t eta, uint64_t f0, uint64_t g0, by_trans *t) {
    uint64_t u = 1, v = 0, q = 0, r = 1;
    int i = 62;
    for (;;) {
        int zeros = __builtin_ctzll(g0 | (UINT64_MAX << i));
        g0 >>= zeros;
        u <<= zeros;
        v <<= zeros;
        eta -= zeros;
        i -= zeros;
        if (i == 0)
            break;
        if (eta < 0) {
            eta = -eta;
            uint64_t tmp;
            tmp = f0; f0 = g0; g0 = (uint64_t)0 - tmp;
            tmp = u;  u = q;   q = (uint64_t)0 - tmp;
            tmp = v;  v = r;   r = (uint64_t)0 - tmp;
        }
        int limit = ((int)eta + 1) > i ? i : ((int)eta + 1);
        if (limit > 6)
            limit = 6;
        uint64_t m = (UINT64_MAX >> (64 - limit)) & 63ULL;
        uint64_t w = (f0 * g0 * (f0 * f0 - 2ULL)) & m;
        g0 += f0 * w;
        q += u * w;
        r += v * w;
    }
    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;
    return eta;
}

static void by_update_fg(int64_t f[7], int64_t g[7], const by_trans *t, int len) {
    const int64_t m62 = (int64_t)P384_M62;
    const p384_i128 u = t->u, v = t->v, q = t->q, r = t->r;
    p384_i128 cf = asr128(u * f[0] + v * g[0], 62);
    p384_i128 cg = asr128(q * f[0] + r * g[0], 62);
    for (int i = 1; i < len; ++i) {
        cf += u * f[i] + v * g[i];
        cg += q * f[i] + r * g[i];
        f[i - 1] = (int64_t)cf & m62;
        g[i - 1] = (int64_t)cg & m62;
        cf = asr128(cf, 62);
        cg = asr128(cg, 62);
    }
    f[len - 1] = (int64_t)cf;
    g[len - 1] = (int64_t)cg;
}

static void by_update_de(int64_t d[7], int64_t e[7], const by_trans *t) {
    const int64_t m62 = (int64_t)P384_M62;
    const int64_t u64 = t->u, v64 = t->v, q64 = t->q, r64 = t->r;
    const uint64_t sd = d[6] < 0 ? UINT64_MAX : 0ULL;
    const uint64_t se = e[6] < 0 ? UINT64_MAX : 0ULL;
    uint64_t md_u = ((uint64_t)u64 & sd) + ((uint64_t)v64 & se);
    uint64_t me_u = ((uint64_t)q64 & sd) + ((uint64_t)r64 & se);
    const p384_i128 u = u64, v = v64, q = q64, r = r64;
    p384_i128 cd = u * d[0] + v * e[0];
    p384_i128 ce = q * d[0] + r * e[0];
    md_u -= (md_u - P384_P0INV_NEG * (uint64_t)cd) & P384_M62;
    me_u -= (me_u - P384_P0INV_NEG * (uint64_t)ce) & P384_M62;
    const p384_i128 md = (int64_t)md_u;
    const p384_i128 me = (int64_t)me_u;
    const p384_i128 md_m62 = shl128_s(md, 62) - md;
    const p384_i128 me_m62 = shl128_s(me, 62) - me;
    cd = asr128(cd + md * P384_P62[0], 62);
    ce = asr128(ce + me * P384_P62[0], 62);
#define BY_DE_STEP(i, pd, pe) do { \
    cd += u * d[i] + v * e[i] + (pd); \
    ce += q * d[i] + r * e[i] + (pe); \
    d[(i) - 1] = (int64_t)cd & m62; \
    e[(i) - 1] = (int64_t)ce & m62; \
    cd = asr128(cd, 62); \
    ce = asr128(ce, 62); \
} while (0)
    BY_DE_STEP(1, md * P384_P62[1], me * P384_P62[1]);
    BY_DE_STEP(2, md * P384_P62[2], me * P384_P62[2]);
    BY_DE_STEP(3, md_m62, me_m62);
    BY_DE_STEP(4, md_m62, me_m62);
    BY_DE_STEP(5, md_m62, me_m62);
    BY_DE_STEP(6, md * P384_P62[6], me * P384_P62[6]);
#undef BY_DE_STEP
    d[6] = (int64_t)cd;
    e[6] = (int64_t)ce;
}

static void by_norm62_add_p(int64_t d[7]) {
    int64_t c = 0;
    for (int i = 0; i < 6; ++i) {
        int64_t s = d[i] + P384_P62[i] + c;
        d[i] = s & (int64_t)P384_M62;
        c = s >> 62;
    }
    d[6] += P384_P62[6] + c;
}

static void by_norm62_sub_p(int64_t d[7]) {
    int64_t c = 0;
    for (int i = 0; i < 6; ++i) {
        int64_t s = d[i] - P384_P62[i] + c;
        d[i] = s & (int64_t)P384_M62;
        c = s < 0 ? -1 : 0;
    }
    d[6] += -P384_P62[6] + c;
}

static void fe_inv_inner(p384_fe *out, const p384_fe *a) {
    p384_fe x = *a;
    fe_normalize_inner(&x);
    uint64_t x0 = (uint64_t)x.v[0], x1 = (uint64_t)x.v[1], x2 = (uint64_t)x.v[2], x3 = (uint64_t)x.v[3];
    uint64_t x4 = (uint64_t)x.v[4], x5 = (uint64_t)x.v[5], x6 = (uint64_t)x.v[6], x7 = (uint64_t)x.v[7];
    if ((x0 | x1 | x2 | x3 | x4 | x5 | x6 | x7) == 0) {
        memset(out, 0, sizeof(*out));
        return;
    }

    int64_t f[7];
    memcpy(f, P384_P62, sizeof(f));
    int64_t g[7];
    g[0] = (int64_t)((x0 | (x1 << 48)) & P384_M62);
    g[1] = (int64_t)(((x1 >> 14) | (x2 << 34)) & P384_M62);
    g[2] = (int64_t)(((x2 >> 28) | (x3 << 20)) & P384_M62);
    g[3] = (int64_t)(((x3 >> 42) | (x4 << 6) | (x5 << 54)) & P384_M62);
    g[4] = (int64_t)(((x5 >> 8) | (x6 << 40)) & P384_M62);
    g[5] = (int64_t)(((x6 >> 22) | (x7 << 26)) & P384_M62);
    g[6] = (int64_t)(x7 >> 36);

    int64_t d[7] = {0, 0, 0, 0, 0, 0, 0};
    int64_t e[7] = {1, 0, 0, 0, 0, 0, 0};
    int64_t eta = -1;
    int len = 7;

    for (;;) {
        by_trans t;
        eta = by_divsteps62_var(eta, (uint64_t)f[0], (uint64_t)g[0], &t);
        by_update_de(d, e, &t);
        by_update_fg(f, g, &t, len);
        while (len > 1) {
            int64_t fh = f[len - 1], fl = f[len - 2];
            int64_t gh = g[len - 1], gl = g[len - 2];
            int f_ok = (fh == 0 && fl >= 0 && fl < (1LL << 60)) ||
                       (fh == -1 && fl >= (3LL << 60));
            int g_ok = (gh == 0 && gl >= 0 && gl < (1LL << 60)) ||
                       (gh == -1 && gl >= (3LL << 60));
            if (!f_ok || !g_ok)
                break;
            if (fh == -1) f[len - 2] = fl - (1LL << 62);
            if (gh == -1) g[len - 2] = gl - (1LL << 62);
            --len;
        }
        int64_t gz = 0;
        for (int i = 0; i < len; ++i)
            gz |= g[i];
        if (gz == 0)
            break;
    }

    if (f[len - 1] < 0) {
        int64_t borrow = 0;
        for (int i = 0; i < 6; ++i) {
            int64_t s = -d[i] - borrow;
            if (s < 0) {
                d[i] = s + (1LL << 62);
                borrow = 1;
            } else {
                d[i] = s;
                borrow = 0;
            }
        }
        d[6] = -d[6] - borrow;
    }
    while (d[6] < 0)
        by_norm62_add_p(d);
    for (;;) {
        int gte = 1;
        for (int i = 6; i >= 0; --i) {
            if (d[i] != P384_P62[i]) {
                gte = d[i] > P384_P62[i];
                break;
            }
        }
        if (!gte)
            break;
        by_norm62_sub_p(d);
    }

    uint64_t d0 = (uint64_t)d[0], d1 = (uint64_t)d[1], d2 = (uint64_t)d[2];
    uint64_t d3 = (uint64_t)d[3], d4 = (uint64_t)d[4], d5 = (uint64_t)d[5];
    uint64_t d6 = (uint64_t)d[6];
    const uint64_t m48 = (uint64_t)P384_M48;
    out->v[0] = (int64_t)(d0 & m48);
    out->v[1] = (int64_t)(((d0 >> 48) | (d1 << 14)) & m48);
    out->v[2] = (int64_t)(((d1 >> 34) | (d2 << 28)) & m48);
    out->v[3] = (int64_t)(((d2 >> 20) | (d3 << 42)) & m48);
    out->v[4] = (int64_t)((d3 >> 6) & m48);
    out->v[5] = (int64_t)(((d3 >> 54) | (d4 << 8)) & m48);
    out->v[6] = (int64_t)(((d4 >> 40) | (d5 << 22)) & m48);
    out->v[7] = (int64_t)((d5 >> 26) | (d6 << 36));
}

/* Public field entry points (accept arbitrary int64_t limbs). */
int p384_fe_from_bytes(p384_fe *r, const unsigned char in[P384_FIELD_BYTES]) {
    uint64_t w[6];
    w[0] = load_be64(in + 40);
    w[1] = load_be64(in + 32);
    w[2] = load_be64(in + 24);
    w[3] = load_be64(in + 16);
    w[4] = load_be64(in + 8);
    w[5] = load_be64(in + 0);
    if (limbs6_gte(w, P384_P64))
        return 0;
    const uint64_t m48 = (uint64_t)P384_M48;
    r->v[0] = (int64_t)(w[0] & m48);
    r->v[1] = (int64_t)(((w[0] >> 48) | (w[1] << 16)) & m48);
    r->v[2] = (int64_t)(((w[1] >> 32) | (w[2] << 32)) & m48);
    r->v[3] = (int64_t)(w[2] >> 16);
    r->v[4] = (int64_t)(w[3] & m48);
    r->v[5] = (int64_t)(((w[3] >> 48) | (w[4] << 16)) & m48);
    r->v[6] = (int64_t)(((w[4] >> 32) | (w[5] << 32)) & m48);
    r->v[7] = (int64_t)(w[5] >> 16);
    return 1;
}

void p384_fe_to_bytes(unsigned char out[P384_FIELD_BYTES], const p384_fe *a) {
    p384_fe t = *a;
    fe_normalize_inner(&t);
    uint64_t v0 = (uint64_t)t.v[0], v1 = (uint64_t)t.v[1], v2 = (uint64_t)t.v[2], v3 = (uint64_t)t.v[3];
    uint64_t v4 = (uint64_t)t.v[4], v5 = (uint64_t)t.v[5], v6 = (uint64_t)t.v[6], v7 = (uint64_t)t.v[7];
    store_be64(out + 40, v0 | (v1 << 48));
    store_be64(out + 32, (v1 >> 16) | (v2 << 32));
    store_be64(out + 24, (v2 >> 32) | (v3 << 16));
    store_be64(out + 16, v4 | (v5 << 48));
    store_be64(out + 8,  (v5 >> 16) | (v6 << 32));
    store_be64(out + 0,  (v6 >> 32) | (v7 << 16));
}

void p384_fe_reduce(p384_fe *r) { fe_reduce_full(r); }
void p384_fe_normalize(p384_fe *r) { fe_normalize_inner(r); }
int p384_fe_is_zero(const p384_fe *a) { return fe_is_zero_full(a); }

int p384_fe_is_odd(const p384_fe *a) {
    p384_fe t = *a;
    fe_normalize_inner(&t);
    return (int)(t.v[0] & 1LL);
}

int p384_fe_equal(const p384_fe *a, const p384_fe *b) {
    p384_fe ta = *a, tb = *b;
    fe_normalize_inner(&ta);
    fe_normalize_inner(&tb);
    int64_t diff = 0;
    for (int i = 0; i < 8; ++i)
        diff |= ta.v[i] ^ tb.v[i];
    return diff == 0;
}

void p384_fe_add(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    p384_fe ta = *a, tb = *b;
    fe_reduce_full(&ta);
    fe_reduce_full(&tb);
    fe_add_raw(r, &ta, &tb);
    fe_reduce_full(r);
}

void p384_fe_sub(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    p384_fe ta = *a, tb = *b;
    fe_reduce_full(&ta);
    fe_reduce_full(&tb);
    fe_sub_raw(r, &ta, &tb);
    fe_reduce_full(r);
}

void p384_fe_neg(p384_fe *r, const p384_fe *a) {
    p384_fe ta = *a;
    fe_reduce_full(&ta);
    fe_neg_raw(r, &ta);
    fe_reduce_full(r);
}

void p384_fe_mul(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    p384_fe ta = *a, tb = *b;
    fe_reduce_full(&ta);
    fe_reduce_full(&tb);
    fe_mul_inner(r, &ta, &tb);
    fe_reduce_full(r);
}

void p384_fe_sqr(p384_fe *r, const p384_fe *a) {
    p384_fe ta = *a;
    fe_reduce_full(&ta);
    fe_sqr_inner(r, &ta);
    fe_reduce_full(r);
}

void p384_fe_inv(p384_fe *r, const p384_fe *a) { fe_inv_inner(r, a); }

int p384_fe_sqrt(p384_fe *r, const p384_fe *a) {
    p384_fe ta = *a;
    fe_reduce_full(&ta);
    return fe_sqrt_inner(r, &ta);
}

/* Jacobian point (X / Z^2, Y / Z^3). Invariant: |x, y| <= 1.2 * 2^48, |z| <= 3.5 * 2^48. */
typedef struct {
    p384_fe x, y, z;
    int inf;
} p384_gej;

P384_INLINE void ge_neg(p384_ge *r, const p384_ge *a) {
    r->x = a->x;
    fe_neg_raw(&r->y, &a->y);
}

/* dbl-2001-b for a = -3 (3M + 5S). Valid secp384r1 points have odd prime order so y != 0. */
static void gej_double_var(p384_gej *r, const p384_gej *a) {
    if (P384_UNLIKELY(a->inf)) {
        r->inf = 1;
        return;
    }
    p384_fe delta, gamma, beta, alpha, t1, t2, gamma2, x3, y3, z3;
    fe_sqr_inner(&delta, &a->z);
    fe_sqr_inner(&gamma, &a->y);
    fe_mul_inner(&beta, &a->x, &gamma);
    fe_sub_raw(&t1, &a->x, &delta);
    fe_add_raw(&t2, &a->x, &delta);
    fe_mul_inner(&alpha, &t1, &t2);
    fe_scale(&alpha, &alpha, 3);

    fe_sqr_inner(&t1, &alpha);
    fe_scale(&t2, &beta, 8);
    fe_sub_raw(&x3, &t1, &t2);

    fe_scale(&t1, &beta, 4);
    fe_sub_raw(&t2, &t1, &x3);
    fe_reduce_par(&x3);
    fe_mul_inner(&t1, &alpha, &t2);
    fe_sqr_inner(&gamma2, &gamma);
    fe_scale(&t2, &gamma2, 8);
    fe_sub_raw(&y3, &t1, &t2);
    fe_reduce_par(&y3);

    fe_add_raw(&t1, &a->y, &a->z);
    fe_sqr_inner(&t2, &t1);
    fe_add_raw(&t1, &gamma, &delta);
    fe_sub_raw(&z3, &t2, &t1);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

/* madd-2007-bl (7M + 4S). Safe when r == a. */
static void gej_add_ge_var(p384_gej *r, const p384_gej *a, const p384_ge *b, int neg_b) {
    if (P384_UNLIKELY(a->inf)) {
        r->x = b->x;
        if (neg_b)
            fe_neg_raw(&r->y, &b->y);
        else
            r->y = b->y;
        fe_set_one(&r->z);
        r->inf = 0;
        return;
    }
    p384_fe z1z1, u2, s2, h, rr, hh, iv, jv, vv, t1, t2, x3, y3, z3;
    fe_sqr_inner(&z1z1, &a->z);
    fe_mul_inner(&u2, &b->x, &z1z1);
    fe_mul_inner(&t1, &a->z, &z1z1);
    fe_mul_inner(&s2, &b->y, &t1);
    fe_sub_raw(&h, &u2, &a->x);
    if (neg_b) {
        fe_add_raw(&rr, &s2, &a->y);
        fe_neg_raw(&rr, &rr);
    } else {
        fe_sub_raw(&rr, &s2, &a->y);
    }
    if (P384_UNLIKELY(fe_is_zero_small(&h))) {
        if (fe_is_zero_small(&rr))
            gej_double_var(r, a);
        else
            r->inf = 1;
        return;
    }
    fe_scale(&rr, &rr, 2);
    fe_sqr_inner(&hh, &h);
    fe_scale(&iv, &hh, 4);
    fe_mul_inner(&jv, &h, &iv);
    fe_mul_inner(&vv, &a->x, &iv);

    fe_sqr_inner(&t1, &rr);
    fe_scale(&t2, &vv, 2);
    fe_add_raw(&t2, &t2, &jv);
    fe_sub_raw(&x3, &t1, &t2);

    fe_sub_raw(&t1, &vv, &x3);
    fe_reduce_par(&x3);
    fe_mul_inner(&t2, &rr, &t1);
    fe_mul_inner(&t1, &a->y, &jv);
    fe_scale(&t1, &t1, 2);
    fe_sub_raw(&y3, &t2, &t1);
    fe_reduce_par(&y3);

    fe_add_raw(&t1, &a->z, &h);
    fe_sqr_inner(&t2, &t1);
    fe_add_raw(&t1, &z1z1, &hh);
    fe_sub_raw(&z3, &t2, &t1);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

P384_INLINE void gej_add_signed_ge(p384_gej *acc, const p384_ge *tab, int16_t d) {
    if (d > 0)
        gej_add_ge_var(acc, acc, &tab[d >> 1], 0);
    else
        gej_add_ge_var(acc, acc, &tab[(-d) >> 1], 1);
}

/* Precomputed odd multiples of G and G2 = 2^192 * G (each entry is one 128-byte cache line). */
#ifndef W_G
#define W_G 14
#endif
#define G_TABLE_SIZE (1 << (W_G - 2))
#ifndef W_P
#define W_P 5
#endif
#define P_TABLE_SIZE (1 << (W_P - 2))

static P384_ALIGN128 p384_ge g_table[G_TABLE_SIZE];
static P384_ALIGN128 p384_ge g2_table[G_TABLE_SIZE];
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

/* Affine doubling with co-Z base lift (2M + 4S for a = -3, shared Z = 2 * base.y). */
static void ge_double_coz_init(p384_fe *dx, p384_fe *dy, p384_fe *rx, p384_fe *ry,
                               p384_fe *z_out, const p384_ge *base) {
    p384_fe one, gamma, beta, alpha, t1, t2, gamma2;
    fe_set_one(&one);
    fe_sqr_inner(&gamma, &base->y);
    fe_mul_inner(&beta, &base->x, &gamma);
    fe_sub_raw(&t1, &base->x, &one);
    fe_add_raw(&t2, &base->x, &one);
    fe_mul_inner(&alpha, &t1, &t2);
    fe_scale(&alpha, &alpha, 3);

    fe_scale(rx, &beta, 4);
    fe_scale(&t2, &beta, 8);
    fe_sqr_inner(&t1, &alpha);
    fe_sub_raw(dx, &t1, &t2);
    fe_reduce_par(dx);

    fe_sub_raw(&t2, rx, dx);
    fe_mul_inner(&t1, &alpha, &t2);
    fe_sqr_inner(&gamma2, &gamma);
    fe_scale(ry, &gamma2, 8);
    fe_sub_raw(dy, &t1, ry);
    fe_reduce_par(rx);
    fe_reduce_par(ry);
    fe_reduce_par(dy);

    fe_scale(z_out, &base->y, 2);
    fe_reduce_par(z_out);
}

/* Forward co-Z odd-multiples build (Meloni ZADD, 5M + 2S per step plus 1M Z-product). */
static void coz_table_forward(p384_fe *z_out, p384_ge *pts, p384_fe *zr,
                              size_t count, const p384_ge *base) {
    p384_fe dx, dy, rx, ry, z_acc;
    ge_double_coz_init(&dx, &dy, &rx, &ry, &z_acc, base);
    for (size_t i = 1; i < count; ++i) {
        p384_fe h, c, w1, w2, dyd, dd, dw, a1, t, x3, y3;
        fe_sub_raw(&h, &rx, &dx);
        fe_reduce_par(&h);
        zr[i] = h;
        fe_mul_inner(&z_acc, &z_acc, &h);
        fe_sqr_inner(&c, &h);
        fe_mul_inner(&w1, &rx, &c);
        fe_mul_inner(&w2, &dx, &c);
        fe_sub_raw(&dyd, &ry, &dy);
        fe_sqr_inner(&dd, &dyd);
        fe_sub_raw(&dw, &w1, &w2);
        fe_mul_inner(&a1, &ry, &dw);
        fe_add_raw(&t, &w1, &w2);
        fe_sub_raw(&x3, &dd, &t);
        fe_reduce_par(&x3);
        fe_sub_raw(&t, &w1, &x3);
        fe_mul_inner(&y3, &dyd, &t);
        fe_sub_raw(&y3, &y3, &a1);
        fe_reduce_par(&y3);
        pts[i].x = x3;
        pts[i].y = y3;
        if (i + 1 < count) {
            fe_mul_inner(&dy, &dy, &dw);
            dx = w2;
            rx = x3;
            ry = y3;
        }
    }
    *z_out = z_acc;
}

static void coz_table_unwind(p384_ge *out, const p384_ge *base,
                             const p384_ge *pts, const p384_fe *zr,
                             size_t count, const p384_fe *inv_top) {
    p384_fe inv = *inv_top;
    for (size_t i = count - 1; i >= 1; --i) {
        p384_fe zi2, zi3;
        fe_sqr_inner(&zi2, &inv);
        fe_mul_inner(&zi3, &zi2, &inv);
        fe_mul_inner(&out[i].x, &pts[i].x, &zi2);
        fe_mul_inner(&out[i].y, &pts[i].y, &zi3);
        if (i > 1)
            fe_mul_inner(&inv, &inv, &zr[i]);
    }
    out[0] = *base;
}

static void init_tables(void) {
    static p384_ge pts[G_TABLE_SIZE];
    static p384_fe zr[G_TABLE_SIZE];
    p384_fe z, inv;
    coz_table_forward(&z, pts, zr, G_TABLE_SIZE, &P384_G);
    fe_inv_inner(&inv, &z);
    coz_table_unwind(g_table, &P384_G, pts, zr, G_TABLE_SIZE, &inv);
    coz_table_forward(&z, pts, zr, G_TABLE_SIZE, &P384_G2);
    fe_inv_inner(&inv, &z);
    coz_table_unwind(g2_table, &P384_G2, pts, zr, G_TABLE_SIZE, &inv);
}

void p384_fast_init(void) {
    pthread_once(&g_once, init_tables);
}

const char *p384_fast_version(void) {
    return "p384-fast (8x48 Karatsuba portable C, Antipa 192-bit 4-MSM)";
}

/* Parse canonical scalar in [0, n - 1] into 6 little-endian 64-bit limbs. */
static int scalar_from_bytes(uint64_t s[6], const unsigned char in[P384_FIELD_BYTES]) {
    s[0] = load_be64(in + 40);
    s[1] = load_be64(in + 32);
    s[2] = load_be64(in + 24);
    s[3] = load_be64(in + 16);
    s[4] = load_be64(in + 8);
    s[5] = load_be64(in + 0);
    return !limbs6_gte(s, P384_N);
}

static inline int u64_bitlen(uint64_t x) {
    return x == 0 ? 0 : (64 - __builtin_clzll(x));
}

static int limbs_bitlen(const uint64_t *a, int n) {
    for (int i = n - 1; i >= 0; --i) {
        if (a[i] != 0)
            return i * 64 + u64_bitlen(a[i]);
    }
    return 0;
}

static int limbs_cmp(const uint64_t *a, const uint64_t *b, int n) {
    for (int i = n - 1; i >= 0; --i) {
        if (a[i] != b[i])
            return a[i] > b[i] ? 1 : -1;
    }
    return 0;
}

static int limbs_gte_shl(const uint64_t *a, const uint64_t *b, int n, int shift) {
    int ws = shift >> 6;
    int bs = shift & 63;
    for (int i = n - 1; i >= 0; --i) {
        uint64_t bv = 0;
        int j = i - ws;
        if (j >= 0) {
            bv = b[j] << bs;
            if (bs != 0 && j - 1 >= 0)
                bv |= b[j - 1] >> (64 - bs);
        }
        if (a[i] != bv)
            return a[i] > bv;
    }
    return 1;
}

static void limbs_sub_shl(uint64_t *a, const uint64_t *b, int n, int shift) {
    int ws = shift >> 6;
    int bs = shift & 63;
    uint64_t borrow = 0;
    for (int i = ws; i < n; ++i) {
        int j = i - ws;
        uint64_t bv = b[j] << bs;
        if (bs != 0 && j - 1 >= 0)
            bv |= b[j - 1] >> (64 - bs);
        uint64_t ai = a[i];
        uint64_t t = ai - bv;
        uint64_t b1 = ai < bv;
        uint64_t r = t - borrow;
        uint64_t b2 = t < borrow;
        a[i] = r;
        borrow = b1 + b2;
    }
}

static void limbs_add_shl(uint64_t *a, const uint64_t *b, int n, int shift) {
    int ws = shift >> 6;
    int bs = shift & 63;
    uint64_t carry = 0;
    for (int i = ws; i < n; ++i) {
        int j = i - ws;
        uint64_t bv = b[j] << bs;
        if (bs != 0 && j - 1 >= 0)
            bv |= b[j - 1] >> (64 - bs);
        uint64_t ai = a[i];
        uint64_t t = ai + bv;
        uint64_t c1 = t < ai;
        uint64_t r = t + carry;
        uint64_t c2 = r < t;
        a[i] = r;
        carry = c1 + c2;
    }
}

static inline uint64_t limbs_top63(const uint64_t a[6], int shift) {
    int wi = shift >> 6;
    int bi = shift & 63;
    uint64_t v = a[wi] >> bi;
    if (bi != 0 && wi + 1 < 6)
        v |= a[wi + 1] << (64 - bi);
    return v;
}

static void limbs_lin_sub(uint64_t *out, const uint64_t *a, const uint64_t *b,
                          uint64_t c0, uint64_t c1, int n) {
    uint64_t ca = 0, cb = 0, borrow = 0;
    for (int i = 0; i < n; ++i) {
        p384_u128 pa = (p384_u128)a[i] * c0 + ca;
        uint64_t va = (uint64_t)pa;
        ca = (uint64_t)(pa >> 64);

        p384_u128 pb = (p384_u128)b[i] * c1 + cb;
        uint64_t vb = (uint64_t)pb;
        cb = (uint64_t)(pb >> 64);

        uint64_t t = va - vb;
        uint64_t b1 = va < vb;
        uint64_t r = t - borrow;
        uint64_t b2 = t < borrow;
        out[i] = r;
        borrow = b1 + b2;
    }
}

static void limbs_lin_add4(uint64_t out[4], const uint64_t a[4], const uint64_t b[4],
                           uint64_t c0, uint64_t c1) {
    uint64_t carry = 0;
    for (int i = 0; i < 4; ++i) {
        p384_u128 s = (p384_u128)carry + (p384_u128)a[i] * c0 + (p384_u128)b[i] * c1;
        out[i] = (uint64_t)s;
        carry = (uint64_t)(s >> 64);
    }
}

/*
 * Lehmer-accelerated partial Euclidean algorithm (Antipa et al. 2005): given
 * 1 <= e < n, produce 1 <= v1 < 2^192, 1 <= v2 < 2^192, and *v2_neg in {0, 1}
 * such that v1 * e == (*v2_neg ? -v2 : v2) (mod n).
 */
static void scalar_half_gcd(uint64_t v1[3], uint64_t v2[3], int *v2_neg, const uint64_t e[6]) {
    uint64_t ra[6], rb[6], ta[4] = {0, 0, 0, 0}, tb[4] = {1, 0, 0, 0};
    uint64_t nr0[6], nr1[6], nt0[4], nt1[4];
    memcpy(ra, P384_N, sizeof(ra));
    memcpy(rb, e, sizeof(rb));
    uint64_t *r0 = ra, *r1 = rb, *t0 = ta, *t1 = tb;
    int sign_r1 = 0;
    int b0 = 384;
    int b1 = limbs_bitlen(r1, 6);

    while (b1 > 192) {
        int shift = b0 - 63;
        int nlimbs = (b0 + 63) >> 6;
        uint64_t u_lo = limbs_top63(r0, shift);
        uint64_t v_lo = limbs_top63(r1, shift);
        uint64_t u_hi = u_lo + 1;
        uint64_t v_hi = v_lo + 1;
        uint64_t thresh = (shift < 192) ? (1ULL << (192 - shift)) : 0ULL;
        uint64_t A = 1, B = 0, C = 0, D = 1;
        int parity = 0, steps = 0;

        while (v_lo > thresh) {
            uint64_t q = u_lo / v_hi;
            if (q == 0 || q != u_hi / v_lo)
                break;
            if (q > ((1ULL << 62) - A) / (C ? C : 1) ||
                q > ((1ULL << 62) - B) / (D ? D : 1))
                break;
            uint64_t nu_lo = u_lo - q * v_hi;
            uint64_t nu_hi = u_hi - q * v_lo;
            u_lo = v_lo; u_hi = v_hi;
            v_lo = nu_lo; v_hi = nu_hi;
            uint64_t nA = A + q * C;
            uint64_t nB = B + q * D;
            A = C; B = D; C = nA; D = nB;
            parity ^= 1;
            ++steps;
        }

        if (steps > 0) {
            if (parity == 0) {
                limbs_lin_sub(nr0, r0, r1, A, B, nlimbs);
                limbs_lin_sub(nr1, r1, r0, D, C, nlimbs);
            } else {
                limbs_lin_sub(nr0, r1, r0, B, A, nlimbs);
                limbs_lin_sub(nr1, r0, r1, C, D, nlimbs);
            }
            for (int i = nlimbs; i < 6; ++i)
                nr0[i] = nr1[i] = 0;
            limbs_lin_add4(nt0, t0, t1, A, B);
            limbs_lin_add4(nt1, t0, t1, C, D);
            memcpy(r0, nr0, (size_t)nlimbs * sizeof(uint64_t));
            memcpy(r1, nr1, (size_t)nlimbs * sizeof(uint64_t));
            memcpy(t0, nt0, sizeof(nt0));
            memcpy(t1, nt1, sizeof(nt1));
            sign_r1 ^= parity;
            b0 = limbs_bitlen(r0, nlimbs);
            b1 = limbs_bitlen(r1, nlimbs);
        } else {
            int sh = b0 - b1;
            if (!limbs_gte_shl(r0, r1, nlimbs, sh))
                --sh;
            limbs_sub_shl(r0, r1, nlimbs, sh);
            limbs_add_shl(t0, t1, 4, sh);
            b0 = limbs_bitlen(r0, nlimbs);
            if (b0 < b1 || (b0 == b1 && limbs_cmp(r0, r1, nlimbs) < 0)) {
                uint64_t *tr = r0; r0 = r1; r1 = tr;
                uint64_t *tt = t0; t0 = t1; t1 = tt;
                int tb_len = b0; b0 = b1; b1 = tb_len;
                sign_r1 ^= 1;
            }
        }
    }
    v1[0] = t1[0]; v1[1] = t1[1]; v1[2] = t1[2];
    v2[0] = r1[0]; v2[1] = r1[1]; v2[2] = r1[2];
    *v2_neg = sign_r1;
}

int p384_scalar_decompose(uint64_t v1[3], uint64_t v2[3], int *v2_neg,
                          const unsigned char e_bytes[P384_FIELD_BYTES]) {
    uint64_t e[6];
    if (!scalar_from_bytes(e, e_bytes))
        return 0;
    if ((e[0] | e[1] | e[2] | e[3] | e[4] | e[5]) == 0)
        return 0;
    scalar_half_gcd(v1, v2, v2_neg, e);
    return 1;
}

/* Compute out = (v1 * s) mod n, where v1 < 2^192 and s < n < 2^384. */
static void scalar_mul_half_mod_n(uint64_t out[6], const uint64_t v1[3], const uint64_t s[6]) {
    uint64_t prod[9] = {0};
    for (int i = 0; i < 3; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 6; ++j) {
            p384_u128 cur = (p384_u128)v1[i] * s[j] + prod[i + j] + carry;
            prod[i + j] = (uint64_t)cur;
            carry = (uint64_t)(cur >> 64);
        }
        prod[i + 6] = carry;
    }

    uint64_t hc[6] = {0};
    for (int i = 0; i < 3; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 3; ++j) {
            p384_u128 cur = (p384_u128)prod[i + 6] * P384_NC[j] + hc[i + j] + carry;
            hc[i + j] = (uint64_t)cur;
            carry = (uint64_t)(cur >> 64);
        }
        hc[i + 3] = carry;
    }

    uint64_t carry = 0;
    for (int i = 0; i < 6; ++i) {
        p384_u128 cur = (p384_u128)prod[i] + hc[i] + carry;
        out[i] = (uint64_t)cur;
        carry = (uint64_t)(cur >> 64);
    }
    if (carry) {
        p384_u128 cur = (p384_u128)out[0] + P384_NC[0];
        out[0] = (uint64_t)cur;
        cur = (p384_u128)out[1] + P384_NC[1] + (uint64_t)(cur >> 64);
        out[1] = (uint64_t)cur;
        cur = (p384_u128)out[2] + P384_NC[2] + (uint64_t)(cur >> 64);
        out[2] = (uint64_t)cur;
        uint64_t c = (uint64_t)(cur >> 64);
        for (int i = 3; i < 6 && c; ++i) {
            cur = (p384_u128)out[i] + c;
            out[i] = (uint64_t)cur;
            c = (uint64_t)(cur >> 64);
        }
    }
    while (limbs6_gte(out, P384_N))
        limbs_sub_shl(out, P384_N, 6, 0);
}

/* Compute width-w wNAF of non-negative 192-bit scalar s (3 limbs). Returns length <= 193. */
static int scalar_wnaf192(int16_t out[194], const uint64_t s[3], int w, size_t *max_idx) {
    uint64_t t[4] = {s[0], s[1], s[2], 0};
    memset(out, 0, 194 * sizeof(int16_t));
    const int32_t width = 1 << w;
    const int32_t half = width >> 1;
    const uint64_t mask = (uint64_t)(width - 1);
    int len = 0;
    size_t midx = 0;
    int bit = 0;
    for (;;) {
        int word = bit >> 6;
        int off = bit & 63;
        if (word >= 4)
            break;
        uint64_t cur = t[word] >> off;
        while (cur == 0) {
            ++word;
            if (word >= 4)
                goto done;
            bit = word << 6;
            off = 0;
            cur = t[word];
        }
        int tz = __builtin_ctzll(cur);
        bit += tz;
        word = bit >> 6;
        off = bit & 63;
        uint64_t win = t[word] >> off;
        if (off + w > 64 && word + 1 < 4)
            win |= t[word + 1] << (64 - off);
        int32_t d = (int32_t)(win & mask);
        if (d >= half) {
            d -= width;
            uint64_t add = (uint64_t)(-d);
            size_t idx = (size_t)(add >> 1);
            if (idx > midx) midx = idx;
            uint64_t lo = add << off;
            uint64_t prev = t[word];
            t[word] = prev + lo;
            uint64_t carry = (t[word] < prev) ? 1ULL : 0ULL;
            if (off > 0)
                carry += add >> (64 - off);
            int k = word + 1;
            while (carry) {
                uint64_t p = t[k];
                t[k] = p + carry;
                carry = (t[k] < p) ? 1ULL : 0ULL;
                ++k;
            }
        } else {
            uint64_t sub = (uint64_t)d;
            size_t idx = (size_t)(sub >> 1);
            if (idx > midx) midx = idx;
            uint64_t lo = sub << off;
            uint64_t prev = t[word];
            t[word] = prev - lo;
            uint64_t borrow = (prev < lo) ? 1ULL : 0ULL;
            if (off > 0)
                borrow += sub >> (64 - off);
            int k = word + 1;
            while (borrow) {
                uint64_t p = t[k];
                t[k] = p - borrow;
                borrow = (p < borrow) ? 1ULL : 0ULL;
                ++k;
            }
        }
        out[bit] = (int16_t)d;
        len = bit + 1;
        bit += w;
    }
done:
    if (max_idx) *max_idx = midx;
    return len;
}

static inline void curve_rhs(p384_fe *rhs, const p384_fe *x) {
    p384_fe x2, x3, x3m;
    fe_sqr_inner(&x2, x);
    fe_mul_inner(&x3, &x2, x);
    fe_scale(&x3m, x, 3);
    fe_sub_raw(rhs, &x3, &x3m);
    fe_add_raw(rhs, rhs, &P384_B);
    fe_reduce_par(rhs);
}

static int fe_is_canonical(const p384_fe *a) {
    for (int i = 0; i < 8; ++i)
        if (a->v[i] < 0 || a->v[i] > P384_M48)
            return 0;
    return !limbs8_gte(a->v, P384_P8);
}

static int ge_is_on_curve(const p384_ge *p) {
    if (!fe_is_canonical(&p->x) || !fe_is_canonical(&p->y))
        return 0;
    p384_fe rhs, y2, diff;
    curve_rhs(&rhs, &p->x);
    fe_sqr_inner(&y2, &p->y);
    fe_sub_raw(&diff, &y2, &rhs);
    return fe_is_zero_small(&diff);
}

int p384_parse_compressed(p384_ge *out, const unsigned char in[P384_COMPRESSED_BYTES]) {
    if (in[0] != 0x02 && in[0] != 0x03)
        return 0;
    p384_fe x, rhs, y;
    if (!p384_fe_from_bytes(&x, in + 1))
        return 0;
    curve_rhs(&rhs, &x);
    if (!fe_sqrt_inner(&y, &rhs))
        return 0;
    int want_odd = in[0] & 1;
    if ((int)(y.v[0] & 1LL) != want_odd) {
        fe_neg_raw(&y, &y);
        fe_normalize_inner(&y);
    }
    out->x = x;
    out->y = y;
    return 1;
}

static void build_pair_affine_odd_tables(p384_ge p_tab[P_TABLE_SIZE], size_t count_p, const p384_ge *p,
                                         p384_ge r_tab[P_TABLE_SIZE], size_t count_r, const p384_ge *r) {
    p384_ge p_pts[P_TABLE_SIZE], r_pts[P_TABLE_SIZE];
    p384_fe p_zr[P_TABLE_SIZE], r_zr[P_TABLE_SIZE];
    int need_p = count_p > 1;
    int need_r = count_r > 1;
    if (need_p && need_r) {
        p384_fe zp, zr, zb, inv_b, inv_p, inv_r;
        coz_table_forward(&zp, p_pts, p_zr, count_p, p);
        coz_table_forward(&zr, r_pts, r_zr, count_r, r);
        fe_mul_inner(&zb, &zp, &zr);
        fe_inv_inner(&inv_b, &zb);
        fe_mul_inner(&inv_p, &inv_b, &zr);
        fe_mul_inner(&inv_r, &inv_b, &zp);
        coz_table_unwind(p_tab, p, p_pts, p_zr, count_p, &inv_p);
        coz_table_unwind(r_tab, r, r_pts, r_zr, count_r, &inv_r);
    } else if (need_p) {
        p384_fe zp, inv_p;
        coz_table_forward(&zp, p_pts, p_zr, count_p, p);
        fe_inv_inner(&inv_p, &zp);
        coz_table_unwind(p_tab, p, p_pts, p_zr, count_p, &inv_p);
        if (count_r == 1) r_tab[0] = *r;
    } else if (need_r) {
        p384_fe zr, inv_r;
        coz_table_forward(&zr, r_pts, r_zr, count_r, r);
        fe_inv_inner(&inv_r, &zr);
        coz_table_unwind(r_tab, r, r_pts, r_zr, count_r, &inv_r);
        if (count_p == 1) p_tab[0] = *p;
    } else {
        if (count_p == 1) p_tab[0] = *p;
        if (count_r == 1) r_tab[0] = *r;
    }
}

int p384_schnorr_core_verify(const p384_ge *pub,
                             const unsigned char rx_bytes[P384_FIELD_BYTES],
                             const unsigned char s_bytes[P384_FIELD_BYTES],
                             const unsigned char e_bytes[P384_FIELD_BYTES]) {
    p384_fast_init();
    p384_fe rx, rhs, ry;
    uint64_t s[6], e[6];
    if (!p384_fe_from_bytes(&rx, rx_bytes) ||
        !scalar_from_bytes(s, s_bytes) ||
        !scalar_from_bytes(e, e_bytes) ||
        !ge_is_on_curve(pub))
        return 0;

    /* Lift rx to -R, where R is the unique curve point with x == rx and even y. */
    curve_rhs(&rhs, &rx);
    if (!fe_sqrt_inner(&ry, &rhs))
        return 0;
    if ((ry.v[0] & 1LL) == 0)
        fe_neg_raw(&ry, &ry);
    p384_ge neg_r = {rx, ry};

    /* Decompose v1 * e == +-v2 (mod n) with 1 <= v1 < 2^192, v2 < 2^192. */
    uint64_t v1[3] = {1, 0, 0};
    uint64_t v2[3] = {0, 0, 0};
    uint64_t sp[6];
    int v2_neg = 0;
    if ((e[0] | e[1] | e[2] | e[3] | e[4] | e[5]) == 0) {
        memcpy(sp, s, sizeof(sp));
    } else {
        scalar_half_gcd(v1, v2, &v2_neg, e);
        scalar_mul_half_mod_n(sp, v1, s);
    }

    p384_ge p_signed;
    if (v2_neg)
        p_signed = *pub;
    else
        ge_neg(&p_signed, pub);

    /* Split sp = s0 + 2^192 * s1 and verify s0*G + s1*G2 + v2*p_signed + v1*(-R) == O. */
    int16_t w_s0[194], w_s1[194], w_v2[194], w_v1[194];
    size_t max_p = 0, max_r = 0;
    int l_s0 = scalar_wnaf192(w_s0, sp, W_G, NULL);
    int l_s1 = scalar_wnaf192(w_s1, sp + 3, W_G, NULL);
    int l_v2 = scalar_wnaf192(w_v2, v2, W_P, &max_p);
    int l_v1 = scalar_wnaf192(w_v1, v1, W_P, &max_r);
    int top = l_s0;
    if (l_s1 > top) top = l_s1;
    if (l_v2 > top) top = l_v2;
    if (l_v1 > top) top = l_v1;

    P384_ALIGN128 p384_ge p_tab[P_TABLE_SIZE], r_tab[P_TABLE_SIZE];
    size_t count_p = l_v2 > 0 ? (max_p + 1) : 0;
    size_t count_r = l_v1 > 0 ? (max_r + 1) : 0;
    build_pair_affine_odd_tables(p_tab, count_p, &p_signed, r_tab, count_r, &neg_r);

    p384_gej acc;
    acc.inf = 1;
    for (int i = top - 1; i >= 0; --i) {
        if (!acc.inf)
            gej_double_var(&acc, &acc);
        if (w_s0[i] != 0)
            gej_add_signed_ge(&acc, g_table, w_s0[i]);
        if (w_s1[i] != 0)
            gej_add_signed_ge(&acc, g2_table, w_s1[i]);
        if (w_v2[i] != 0)
            gej_add_signed_ge(&acc, p_tab, w_v2[i]);
        if (w_v1[i] != 0)
            gej_add_signed_ge(&acc, r_tab, w_v1[i]);
    }
    return acc.inf || fe_is_zero_small(&acc.z);
}

int p384_schnorr_verify_compressed(const unsigned char pub[P384_COMPRESSED_BYTES],
                                   const unsigned char rx[P384_FIELD_BYTES],
                                   const unsigned char s[P384_FIELD_BYTES],
                                   const unsigned char e[P384_FIELD_BYTES]) {
    p384_ge pt;
    if (!p384_parse_compressed(&pt, pub))
        return 0;
    return p384_schnorr_core_verify(&pt, rx, s, e);
}
