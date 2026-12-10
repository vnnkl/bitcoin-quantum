/*
 * Variable-time P-384 (secp384r1) Schnorr-core verifier.
 *
 * Portable 64-bit C core using 6x64 little-endian field arithmetic mod
 * p = 2^384 - 2^128 - 2^96 + 2^32 - 1 (elements kept weakly reduced in
 * [0, 2^384 - 1]) with 2-stage 64-bit Solinas folding, a 381S + 13M addition
 * chain for sqrt(a) = a^((p + 1) / 4), variable-time 62-step Bernstein-Yang
 * modular inversion on signed radix-2^62 limbs (using -p^-1 mod 2^62 = 2^32 + 1),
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
#else
#define P384_INLINE static inline
#define P384_UNLIKELY(x) (x)
#endif

#if !defined(__SIZEOF_INT128__) || defined(P384_NO_INT128)
#error "tools/p384/fast requires 128-bit integer support (__int128)"
#endif

__extension__ typedef unsigned __int128 p384_u128;
__extension__ typedef __int128 p384_i128;

P384_INLINE p384_i128 i128_shr(p384_i128 x, unsigned s) {
    return x < 0 ? ~((~x) >> s) : (x >> s);
}

/* Field modulus p = 2^384 - 2^128 - 2^96 + 2^32 - 1 and c = 2^384 - p. */
static const uint64_t P384_P[6] = {
    0x00000000ffffffffULL, 0xffffffff00000000ULL, 0xfffffffffffffffeULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0xffffffffffffffffULL
};
#define P384_C0 0xffffffff00000001ULL
#define P384_C1 0x00000000ffffffffULL
#define P384_C2 0x0000000000000001ULL

/* Curve parameter b, base point G, and G2 = 2^192 * G for secp384r1. */
static const p384_fe P384_B = {{
    0x2a85c8edd3ec2aefULL, 0xc656398d8a2ed19dULL, 0x0314088f5013875aULL,
    0x181d9c6efe814112ULL, 0x988e056be3f82d19ULL, 0xb3312fa7e23ee7e4ULL
}};

static const p384_ge P384_G = {
    {{
        0x3a545e3872760ab7ULL, 0x5502f25dbf55296cULL, 0x59f741e082542a38ULL,
        0x6e1d3b628ba79b98ULL, 0x8eb1c71ef320ad74ULL, 0xaa87ca22be8b0537ULL
    }},
    {{
        0x7a431d7c90ea0e5fULL, 0x0a60b1ce1d7e819dULL, 0xe9da3113b5f0b8c0ULL,
        0xf8f41dbd289a147cULL, 0x5d9e98bf9292dc29ULL, 0x3617de4a96262c6fULL
    }}
};

static const p384_ge P384_G2 = {
    {{
        0xa628b09aaa03bd53ULL, 0xba065458a4f52d78ULL, 0xdb2987894d10ddeaULL,
        0xb42a31af8a3e297dULL, 0x40f7f9e706421279ULL, 0xc19e0b4c800119c4ULL
    }},
    {{
        0x822d0fc5e6c88c41ULL, 0xaf68aa6de639d858ULL, 0xc1c7cad135f6ebf2ULL,
        0x577a30eae3567af9ULL, 0xe5a0191d1f5b77f6ULL, 0x16f3fdbf0356b301ULL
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

/* Add c = 2^384 - p to a 6-limb value; returns carry out of bit 383 (0 or 1). */
P384_INLINE uint64_t fe_add_c_masked(uint64_t v[6], uint64_t mask) {
    p384_u128 w = (p384_u128)v[0] + (P384_C0 & mask);
    v[0] = (uint64_t)w;
    w = (p384_u128)v[1] + (P384_C1 & mask) + (uint64_t)(w >> 64);
    v[1] = (uint64_t)w;
    w = (p384_u128)v[2] + (P384_C2 & mask) + (uint64_t)(w >> 64);
    v[2] = (uint64_t)w;
    w = (p384_u128)v[3] + (uint64_t)(w >> 64);
    v[3] = (uint64_t)w;
    w = (p384_u128)v[4] + (uint64_t)(w >> 64);
    v[4] = (uint64_t)w;
    w = (p384_u128)v[5] + (uint64_t)(w >> 64);
    v[5] = (uint64_t)w;
    return (uint64_t)(w >> 64);
}

/* Subtract c = 2^384 - p from a 6-limb value; returns borrow out of bit 383 (0 or 1). */
P384_INLINE uint64_t fe_sub_c_masked(uint64_t v[6], uint64_t mask) {
    p384_u128 w = (p384_u128)v[0] - (P384_C0 & mask);
    v[0] = (uint64_t)w;
    uint64_t b = (uint64_t)(w >> 127);
    w = (p384_u128)v[1] - (P384_C1 & mask) - b;
    v[1] = (uint64_t)w;
    b = (uint64_t)(w >> 127);
    w = (p384_u128)v[2] - (P384_C2 & mask) - b;
    v[2] = (uint64_t)w;
    b = (uint64_t)(w >> 127);
    w = (p384_u128)v[3] - b;
    v[3] = (uint64_t)w;
    b = (uint64_t)(w >> 127);
    w = (p384_u128)v[4] - b;
    v[4] = (uint64_t)w;
    b = (uint64_t)(w >> 127);
    w = (p384_u128)v[5] - b;
    v[5] = (uint64_t)w;
    return (uint64_t)(w >> 127);
}

P384_INLINE void fe_normalize_inner(p384_fe *r) {
    if (P384_UNLIKELY(limbs6_gte(r->v, P384_P)))
        (void)fe_add_c_masked(r->v, UINT64_MAX);
}

P384_INLINE void fe_set_one(p384_fe *r) {
    r->v[0] = 1; r->v[1] = 0; r->v[2] = 0;
    r->v[3] = 0; r->v[4] = 0; r->v[5] = 0;
}

P384_INLINE int fe_is_zero_inner(const p384_fe *a) {
    uint64_t v0 = a->v[0];
    if (v0 != 0 && v0 != 0x00000000ffffffffULL)
        return 0;
    if ((a->v[0] | a->v[1] | a->v[2] | a->v[3] | a->v[4] | a->v[5]) == 0)
        return 1;
    return a->v[0] == P384_P[0] && a->v[1] == P384_P[1] && a->v[2] == P384_P[2] &&
           a->v[3] == P384_P[3] && a->v[4] == P384_P[4] && a->v[5] == P384_P[5];
}

/* Field addition keeping result in [0, 2^384 - 1] for all inputs in [0, 2^384 - 1]. */
P384_INLINE void fe_add_inner(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    uint64_t t[6];
    p384_u128 w = (p384_u128)a->v[0] + b->v[0];
    t[0] = (uint64_t)w;
    w = (p384_u128)a->v[1] + b->v[1] + (uint64_t)(w >> 64);
    t[1] = (uint64_t)w;
    w = (p384_u128)a->v[2] + b->v[2] + (uint64_t)(w >> 64);
    t[2] = (uint64_t)w;
    w = (p384_u128)a->v[3] + b->v[3] + (uint64_t)(w >> 64);
    t[3] = (uint64_t)w;
    w = (p384_u128)a->v[4] + b->v[4] + (uint64_t)(w >> 64);
    t[4] = (uint64_t)w;
    w = (p384_u128)a->v[5] + b->v[5] + (uint64_t)(w >> 64);
    t[5] = (uint64_t)w;
    uint64_t c = (uint64_t)0 - (uint64_t)(w >> 64);
    if (P384_UNLIKELY(fe_add_c_masked(t, c)))
        (void)fe_add_c_masked(t, UINT64_MAX);
    r->v[0] = t[0]; r->v[1] = t[1]; r->v[2] = t[2];
    r->v[3] = t[3]; r->v[4] = t[4]; r->v[5] = t[5];
}

/* Field subtraction keeping result in [0, 2^384 - 1] for all inputs in [0, 2^384 - 1]. */
P384_INLINE void fe_sub_inner(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    uint64_t t[6];
    p384_u128 w = (p384_u128)a->v[0] - b->v[0];
    t[0] = (uint64_t)w;
    uint64_t br = (uint64_t)(w >> 127);
    w = (p384_u128)a->v[1] - b->v[1] - br;
    t[1] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    w = (p384_u128)a->v[2] - b->v[2] - br;
    t[2] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    w = (p384_u128)a->v[3] - b->v[3] - br;
    t[3] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    w = (p384_u128)a->v[4] - b->v[4] - br;
    t[4] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    w = (p384_u128)a->v[5] - b->v[5] - br;
    t[5] = (uint64_t)w;
    uint64_t mask = (uint64_t)0 - (uint64_t)(w >> 127);
    if (P384_UNLIKELY(fe_sub_c_masked(t, mask)))
        (void)fe_sub_c_masked(t, UINT64_MAX);
    r->v[0] = t[0]; r->v[1] = t[1]; r->v[2] = t[2];
    r->v[3] = t[3]; r->v[4] = t[4]; r->v[5] = t[5];
}

P384_INLINE void fe_neg_inner(p384_fe *r, const p384_fe *a) {
    p384_fe z = *a;
    fe_normalize_inner(&z);
    if ((z.v[0] | z.v[1] | z.v[2] | z.v[3] | z.v[4] | z.v[5]) == 0) {
        *r = z;
        return;
    }
    p384_u128 w = (p384_u128)P384_P[0] - z.v[0];
    r->v[0] = (uint64_t)w;
    uint64_t br = (uint64_t)(w >> 127);
    w = (p384_u128)P384_P[1] - z.v[1] - br;
    r->v[1] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    w = (p384_u128)P384_P[2] - z.v[2] - br;
    r->v[2] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    w = (p384_u128)P384_P[3] - z.v[3] - br;
    r->v[3] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    w = (p384_u128)P384_P[4] - z.v[4] - br;
    r->v[4] = (uint64_t)w;
    br = (uint64_t)(w >> 127);
    r->v[5] = P384_P[5] - z.v[5] - br;
}

P384_INLINE void fe_dbl_inner(p384_fe *r, const p384_fe *a) {
    uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2];
    uint64_t a3 = a->v[3], a4 = a->v[4], a5 = a->v[5];
    uint64_t t[6];
    t[0] = a0 << 1;
    t[1] = (a1 << 1) | (a0 >> 63);
    t[2] = (a2 << 1) | (a1 >> 63);
    t[3] = (a3 << 1) | (a2 >> 63);
    t[4] = (a4 << 1) | (a3 >> 63);
    t[5] = (a5 << 1) | (a4 >> 63);
    uint64_t mask = (uint64_t)0 - (a5 >> 63);
    if (P384_UNLIKELY(fe_add_c_masked(t, mask)))
        (void)fe_add_c_masked(t, UINT64_MAX);
    r->v[0] = t[0]; r->v[1] = t[1]; r->v[2] = t[2];
    r->v[3] = t[3]; r->v[4] = t[4]; r->v[5] = t[5];
}

/* Fold an arbitrary 768-bit integer (12 little-endian uint64_t limbs) into [0, 2^384 - 1] mod p. */
P384_INLINE void fe_reduce_solinas(p384_fe *r,
                                   uint64_t r0, uint64_t r1, uint64_t r2,
                                   uint64_t r3, uint64_t r4, uint64_t r5,
                                   uint64_t r6, uint64_t r7, uint64_t r8,
                                   uint64_t r9, uint64_t r10, uint64_t r11) {
    uint64_t u0 = r6 << 32;
    uint64_t u1 = (r6 >> 32) | (r7 << 32);
    uint64_t u2 = (r7 >> 32) | (r8 << 32);
    uint64_t u3 = (r8 >> 32) | (r9 << 32);
    uint64_t u4 = (r9 >> 32) | (r10 << 32);
    uint64_t u5 = (r10 >> 32) | (r11 << 32);
    uint64_t u6 = r11 >> 32;

    /* T = H*(2^128 + 2^96 - 2^32) >> 384 = (r10 + 2^64*r11) + (u5 + 2^64*u6) - u6 in [0, 2^128 + 2^96). */
    p384_i128 ta = (p384_i128)r10 + (p384_i128)u5 - (p384_i128)u6;
    uint64_t t0 = (uint64_t)ta;
    ta = (p384_i128)r11 + (p384_i128)u6 + i128_shr(ta, 64);
    uint64_t t1 = (uint64_t)ta;
    uint64_t t2 = (uint64_t)i128_shr(ta, 64);

    /* V = T << 32 (v2 < 2^33). */
    uint64_t v0 = t0 << 32;
    uint64_t v1 = (t0 >> 32) | (t1 << 32);
    uint64_t v2 = (t1 >> 32) | (t2 << 32);

    /* Pre-add p so the 6-limb folded sum is strictly positive with carry q in [0, 4]. */
    uint64_t s[6];
    p384_i128 acc = (p384_i128)r0 + r6 - u0 + t0 - v0 + P384_P[0];
    s[0] = (uint64_t)acc; acc = i128_shr(acc, 64);
    acc += (p384_i128)r1 + r7 + u0 - u1 + t1 + v0 - v1 + P384_P[1];
    s[1] = (uint64_t)acc; acc = i128_shr(acc, 64);
    acc += (p384_i128)r2 + r8 + r6 + u1 - u2 + t2 + t0 + v1 - v2 + P384_P[2];
    s[2] = (uint64_t)acc; acc = i128_shr(acc, 64);
    acc += (p384_i128)r3 + r9 + r7 + u2 - u3 + t1 + v2 + P384_P[3];
    s[3] = (uint64_t)acc; acc = i128_shr(acc, 64);
    acc += (p384_i128)r4 + r10 + r8 + u3 - u4 + t2 + P384_P[4];
    s[4] = (uint64_t)acc; acc = i128_shr(acc, 64);
    acc += (p384_i128)r5 + r11 + r9 + u4 - u5 + P384_P[5];
    s[5] = (uint64_t)acc;
    uint64_t q = (uint64_t)i128_shr(acc, 64);

    /* Fold q * 2^384 == q * (2^128 + 2^96 - 2^32 + 1) (mod p). */
    acc = (p384_i128)s[0] + (p384_i128)q - (p384_i128)(q << 32);
    s[0] = (uint64_t)acc; acc = i128_shr(acc, 64);
    acc += (p384_i128)s[1] + (p384_i128)(q << 32);
    s[1] = (uint64_t)acc; acc = i128_shr(acc, 64);
    acc += (p384_i128)s[2] + (p384_i128)q;
    s[2] = (uint64_t)acc;
    p384_u128 w = (p384_u128)s[3] + (uint64_t)i128_shr(acc, 64);
    s[3] = (uint64_t)w;
    w = (p384_u128)s[4] + (uint64_t)(w >> 64);
    s[4] = (uint64_t)w;
    w = (p384_u128)s[5] + (uint64_t)(w >> 64);
    s[5] = (uint64_t)w;
    if (P384_UNLIKELY(w >> 64))
        (void)fe_add_c_masked(s, UINT64_MAX);
    r->v[0] = s[0]; r->v[1] = s[1]; r->v[2] = s[2];
    r->v[3] = s[3]; r->v[4] = s[4]; r->v[5] = s[5];
}

#define MULACC(lo, hi, c, x, y) do { \
    p384_u128 _p = (p384_u128)(x) * (y); \
    p384_u128 _s = (p384_u128)(lo) + (uint64_t)_p; \
    (lo) = (uint64_t)_s; \
    p384_u128 _h = (p384_u128)(hi) + (uint64_t)(_p >> 64) + (uint64_t)(_s >> 64); \
    (hi) = (uint64_t)_h; \
    (c) += (uint64_t)(_h >> 64); \
} while (0)

#define MULACC_DBL(lo, hi, c, x, y) do { \
    p384_u128 _p = (p384_u128)(x) * (y); \
    uint64_t _pl = (uint64_t)_p; \
    uint64_t _ph = (uint64_t)(_p >> 64); \
    uint64_t _top = _ph >> 63; \
    _ph = (_ph << 1) | (_pl >> 63); \
    _pl <<= 1; \
    p384_u128 _s = (p384_u128)(lo) + _pl; \
    (lo) = (uint64_t)_s; \
    p384_u128 _h = (p384_u128)(hi) + _ph + (uint64_t)(_s >> 64); \
    (hi) = (uint64_t)_h; \
    (c) += _top + (uint64_t)(_h >> 64); \
} while (0)

#define SHIFT_COL(out, lo, hi, c) do { \
    (out) = (lo); (lo) = (hi); (hi) = (c); (c) = 0; \
} while (0)

static inline void fe_mul_inner(p384_fe *r, const p384_fe *a, const p384_fe *b) {
    const uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2];
    const uint64_t a3 = a->v[3], a4 = a->v[4], a5 = a->v[5];
    const uint64_t b0 = b->v[0], b1 = b->v[1], b2 = b->v[2];
    const uint64_t b3 = b->v[3], b4 = b->v[4], b5 = b->v[5];
    uint64_t r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11;
    uint64_t lo = 0, hi = 0, c = 0;

    MULACC(lo, hi, c, a0, b0);
    SHIFT_COL(r0, lo, hi, c);

    MULACC(lo, hi, c, a0, b1); MULACC(lo, hi, c, a1, b0);
    SHIFT_COL(r1, lo, hi, c);

    MULACC(lo, hi, c, a0, b2); MULACC(lo, hi, c, a1, b1); MULACC(lo, hi, c, a2, b0);
    SHIFT_COL(r2, lo, hi, c);

    MULACC(lo, hi, c, a0, b3); MULACC(lo, hi, c, a1, b2); MULACC(lo, hi, c, a2, b1); MULACC(lo, hi, c, a3, b0);
    SHIFT_COL(r3, lo, hi, c);

    MULACC(lo, hi, c, a0, b4); MULACC(lo, hi, c, a1, b3); MULACC(lo, hi, c, a2, b2); MULACC(lo, hi, c, a3, b1); MULACC(lo, hi, c, a4, b0);
    SHIFT_COL(r4, lo, hi, c);

    MULACC(lo, hi, c, a0, b5); MULACC(lo, hi, c, a1, b4); MULACC(lo, hi, c, a2, b3); MULACC(lo, hi, c, a3, b2); MULACC(lo, hi, c, a4, b1); MULACC(lo, hi, c, a5, b0);
    SHIFT_COL(r5, lo, hi, c);

    MULACC(lo, hi, c, a1, b5); MULACC(lo, hi, c, a2, b4); MULACC(lo, hi, c, a3, b3); MULACC(lo, hi, c, a4, b2); MULACC(lo, hi, c, a5, b1);
    SHIFT_COL(r6, lo, hi, c);

    MULACC(lo, hi, c, a2, b5); MULACC(lo, hi, c, a3, b4); MULACC(lo, hi, c, a4, b3); MULACC(lo, hi, c, a5, b2);
    SHIFT_COL(r7, lo, hi, c);

    MULACC(lo, hi, c, a3, b5); MULACC(lo, hi, c, a4, b4); MULACC(lo, hi, c, a5, b3);
    SHIFT_COL(r8, lo, hi, c);

    MULACC(lo, hi, c, a4, b5); MULACC(lo, hi, c, a5, b4);
    SHIFT_COL(r9, lo, hi, c);

    MULACC(lo, hi, c, a5, b5);
    r10 = lo; r11 = hi;

    fe_reduce_solinas(r, r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11);
}

static inline void fe_sqr_inner(p384_fe *r, const p384_fe *a) {
    const uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2];
    const uint64_t a3 = a->v[3], a4 = a->v[4], a5 = a->v[5];
    uint64_t r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11;
    uint64_t lo = 0, hi = 0, c = 0;

    MULACC(lo, hi, c, a0, a0);
    SHIFT_COL(r0, lo, hi, c);

    MULACC_DBL(lo, hi, c, a0, a1);
    SHIFT_COL(r1, lo, hi, c);

    MULACC_DBL(lo, hi, c, a0, a2); MULACC(lo, hi, c, a1, a1);
    SHIFT_COL(r2, lo, hi, c);

    MULACC_DBL(lo, hi, c, a0, a3); MULACC_DBL(lo, hi, c, a1, a2);
    SHIFT_COL(r3, lo, hi, c);

    MULACC_DBL(lo, hi, c, a0, a4); MULACC_DBL(lo, hi, c, a1, a3); MULACC(lo, hi, c, a2, a2);
    SHIFT_COL(r4, lo, hi, c);

    MULACC_DBL(lo, hi, c, a0, a5); MULACC_DBL(lo, hi, c, a1, a4); MULACC_DBL(lo, hi, c, a2, a3);
    SHIFT_COL(r5, lo, hi, c);

    MULACC_DBL(lo, hi, c, a1, a5); MULACC_DBL(lo, hi, c, a2, a4); MULACC(lo, hi, c, a3, a3);
    SHIFT_COL(r6, lo, hi, c);

    MULACC_DBL(lo, hi, c, a2, a5); MULACC_DBL(lo, hi, c, a3, a4);
    SHIFT_COL(r7, lo, hi, c);

    MULACC_DBL(lo, hi, c, a3, a5); MULACC(lo, hi, c, a4, a4);
    SHIFT_COL(r8, lo, hi, c);

    MULACC_DBL(lo, hi, c, a4, a5);
    SHIFT_COL(r9, lo, hi, c);

    MULACC(lo, hi, c, a5, a5);
    r10 = lo; r11 = hi;

    fe_reduce_solinas(r, r0, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11);
}

#undef MULACC
#undef MULACC_DBL
#undef SHIFT_COL

static void fe_sqrn(p384_fe *r, const p384_fe *a, int n) {
    p384_fe t = *a;
    for (int i = 0; i < n; ++i)
        fe_sqr_inner(&t, &t);
    *r = t;
}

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
    fe_sub_inner(&t, &chk, a);
    if (!fe_is_zero_inner(&t))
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
    p384_i128 cf = i128_shr(u * f[0] + v * g[0], 62);
    p384_i128 cg = i128_shr(q * f[0] + r * g[0], 62);
    for (int i = 1; i < len; ++i) {
        cf += u * f[i] + v * g[i];
        cg += q * f[i] + r * g[i];
        f[i - 1] = (int64_t)cf & m62;
        g[i - 1] = (int64_t)cg & m62;
        cf = i128_shr(cf, 62);
        cg = i128_shr(cg, 62);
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
    cd = i128_shr(cd + md * P384_P62[0], 62);
    ce = i128_shr(ce + me * P384_P62[0], 62);
    for (int i = 1; i < 7; ++i) {
        cd += u * d[i] + v * e[i] + md * P384_P62[i];
        ce += q * d[i] + r * e[i] + me * P384_P62[i];
        d[i - 1] = (int64_t)cd & m62;
        e[i - 1] = (int64_t)ce & m62;
        cd = i128_shr(cd, 62);
        ce = i128_shr(ce, 62);
    }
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
    if ((x.v[0] | x.v[1] | x.v[2] | x.v[3] | x.v[4] | x.v[5]) == 0) {
        memset(out, 0, sizeof(*out));
        return;
    }

    int64_t f[7];
    memcpy(f, P384_P62, sizeof(f));
    int64_t g[7];
    g[0] = (int64_t)(x.v[0] & P384_M62);
    g[1] = (int64_t)(((x.v[0] >> 62) | (x.v[1] << 2)) & P384_M62);
    g[2] = (int64_t)(((x.v[1] >> 60) | (x.v[2] << 4)) & P384_M62);
    g[3] = (int64_t)(((x.v[2] >> 58) | (x.v[3] << 6)) & P384_M62);
    g[4] = (int64_t)(((x.v[3] >> 56) | (x.v[4] << 8)) & P384_M62);
    g[5] = (int64_t)(((x.v[4] >> 54) | (x.v[5] << 10)) & P384_M62);
    g[6] = (int64_t)(x.v[5] >> 52);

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
    out->v[0] = d0 | (d1 << 62);
    out->v[1] = (d1 >> 2) | (d2 << 60);
    out->v[2] = (d2 >> 4) | (d3 << 58);
    out->v[3] = (d3 >> 6) | (d4 << 56);
    out->v[4] = (d4 >> 8) | (d5 << 54);
    out->v[5] = (d5 >> 10) | (d6 << 52);
}

/* Public field entry points. */
int p384_fe_from_bytes(p384_fe *r, const unsigned char in[P384_FIELD_BYTES]) {
    uint64_t v[6];
    v[0] = load_be64(in + 40);
    v[1] = load_be64(in + 32);
    v[2] = load_be64(in + 24);
    v[3] = load_be64(in + 16);
    v[4] = load_be64(in + 8);
    v[5] = load_be64(in + 0);
    if (limbs6_gte(v, P384_P))
        return 0;
    memcpy(r->v, v, sizeof(v));
    return 1;
}

void p384_fe_to_bytes(unsigned char out[P384_FIELD_BYTES], const p384_fe *a) {
    p384_fe t = *a;
    fe_normalize_inner(&t);
    store_be64(out + 0, t.v[5]);
    store_be64(out + 8, t.v[4]);
    store_be64(out + 16, t.v[3]);
    store_be64(out + 24, t.v[2]);
    store_be64(out + 32, t.v[1]);
    store_be64(out + 40, t.v[0]);
}

void p384_fe_normalize(p384_fe *r) { fe_normalize_inner(r); }
int p384_fe_is_zero(const p384_fe *a) { return fe_is_zero_inner(a); }

int p384_fe_is_odd(const p384_fe *a) {
    p384_fe t = *a;
    fe_normalize_inner(&t);
    return (int)(t.v[0] & 1ULL);
}

int p384_fe_equal(const p384_fe *a, const p384_fe *b) {
    p384_fe ta = *a, tb = *b;
    fe_normalize_inner(&ta);
    fe_normalize_inner(&tb);
    return ((ta.v[0] ^ tb.v[0]) | (ta.v[1] ^ tb.v[1]) | (ta.v[2] ^ tb.v[2]) |
            (ta.v[3] ^ tb.v[3]) | (ta.v[4] ^ tb.v[4]) | (ta.v[5] ^ tb.v[5])) == 0;
}

void p384_fe_add(p384_fe *r, const p384_fe *a, const p384_fe *b) { fe_add_inner(r, a, b); }
void p384_fe_sub(p384_fe *r, const p384_fe *a, const p384_fe *b) { fe_sub_inner(r, a, b); }
void p384_fe_neg(p384_fe *r, const p384_fe *a) { fe_neg_inner(r, a); }
void p384_fe_mul(p384_fe *r, const p384_fe *a, const p384_fe *b) { fe_mul_inner(r, a, b); }
void p384_fe_sqr(p384_fe *r, const p384_fe *a) { fe_sqr_inner(r, a); }
void p384_fe_inv(p384_fe *r, const p384_fe *a) { fe_inv_inner(r, a); }
int p384_fe_sqrt(p384_fe *r, const p384_fe *a) { return fe_sqrt_inner(r, a); }

/* Jacobian point (X / Z^2, Y / Z^3). */
typedef struct {
    p384_fe x, y, z;
    int inf;
} p384_gej;

P384_INLINE void ge_neg(p384_ge *r, const p384_ge *a) {
    r->x = a->x;
    fe_neg_inner(&r->y, &a->y);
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
    fe_sub_inner(&t1, &a->x, &delta);
    fe_add_inner(&t2, &a->x, &delta);
    fe_mul_inner(&t1, &t1, &t2);
    fe_dbl_inner(&alpha, &t1);
    fe_add_inner(&alpha, &alpha, &t1); /* 3 * (X - Z^2) * (X + Z^2) */

    fe_sqr_inner(&t1, &alpha);
    fe_dbl_inner(&beta, &beta);        /* 2 * beta */
    fe_dbl_inner(&beta, &beta);        /* 4 * beta */
    fe_dbl_inner(&t2, &beta);          /* 8 * beta */
    fe_sub_inner(&x3, &t1, &t2);

    fe_sub_inner(&t2, &beta, &x3);
    fe_mul_inner(&t1, &alpha, &t2);
    fe_sqr_inner(&gamma2, &gamma);
    fe_dbl_inner(&gamma2, &gamma2);    /* 2 * gamma^2 */
    fe_dbl_inner(&gamma2, &gamma2);    /* 4 * gamma^2 */
    fe_dbl_inner(&gamma2, &gamma2);    /* 8 * gamma^2 */
    fe_sub_inner(&y3, &t1, &gamma2);

    fe_add_inner(&t1, &a->y, &a->z);
    fe_sqr_inner(&t2, &t1);
    fe_sub_inner(&t2, &t2, &gamma);
    fe_sub_inner(&z3, &t2, &delta);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

/* madd-2007-bl (7M + 4S). Safe when r == a. */
static void gej_add_ge_var(p384_gej *r, const p384_gej *a, const p384_ge *b) {
    if (P384_UNLIKELY(a->inf)) {
        r->x = b->x;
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
    fe_sub_inner(&h, &u2, &a->x);
    fe_sub_inner(&rr, &s2, &a->y);
    if (P384_UNLIKELY(fe_is_zero_inner(&h))) {
        if (fe_is_zero_inner(&rr))
            gej_double_var(r, a);
        else
            r->inf = 1;
        return;
    }
    fe_dbl_inner(&rr, &rr);
    fe_sqr_inner(&hh, &h);
    fe_dbl_inner(&iv, &hh);
    fe_dbl_inner(&iv, &iv);
    fe_mul_inner(&jv, &h, &iv);
    fe_mul_inner(&vv, &a->x, &iv);

    fe_sqr_inner(&t1, &rr);
    fe_dbl_inner(&t2, &vv);
    fe_add_inner(&t2, &t2, &jv);
    fe_sub_inner(&x3, &t1, &t2);

    fe_sub_inner(&t1, &vv, &x3);
    fe_mul_inner(&t2, &rr, &t1);
    fe_mul_inner(&t1, &a->y, &jv);
    fe_dbl_inner(&t1, &t1);
    fe_sub_inner(&y3, &t2, &t1);

    fe_add_inner(&t1, &a->z, &h);
    fe_sqr_inner(&t2, &t1);
    fe_sub_inner(&t2, &t2, &z1z1);
    fe_sub_inner(&z3, &t2, &hh);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

static inline void gej_add_signed_ge(p384_gej *acc, const p384_ge *tab, int16_t d) {
    if (d > 0) {
        gej_add_ge_var(acc, acc, &tab[d >> 1]);
    } else {
        p384_ge neg;
        ge_neg(&neg, &tab[(-d) >> 1]);
        gej_add_ge_var(acc, acc, &neg);
    }
}

/* Precomputed odd multiples of G and G2 = 2^192 * G. */
#ifndef W_G
#define W_G 12
#endif
#define G_TABLE_SIZE (1 << (W_G - 2))
#ifndef W_P
#define W_P 5
#endif
#define P_TABLE_SIZE (1 << (W_P - 2))

static p384_ge g_table[G_TABLE_SIZE];
static p384_ge g2_table[G_TABLE_SIZE];
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

/*
 * Affine doubling with co-Z base lift (2M + 4S for a = -3): computes (dx, dy) = 2*base
 * and (rx, ry) = base lifted to their shared Jacobian Z = 2 * base.y (reusing 4*beta
 * and 8*gamma^2 directly instead of rescaling base with Z^2 and Z^3).
 */
static void ge_double_coz_init(p384_fe *dx, p384_fe *dy, p384_fe *rx, p384_fe *ry,
                               p384_fe *z_out, const p384_ge *base) {
    p384_fe one, gamma, beta, alpha, t1, t2, gamma2;
    fe_set_one(&one);
    fe_sqr_inner(&gamma, &base->y);
    fe_mul_inner(&beta, &base->x, &gamma);
    fe_sub_inner(&t1, &base->x, &one);
    fe_add_inner(&t2, &base->x, &one);
    fe_mul_inner(&t1, &t1, &t2);
    fe_dbl_inner(&alpha, &t1);
    fe_add_inner(&alpha, &alpha, &t1);

    fe_dbl_inner(&beta, &beta);        /* 2 * beta */
    fe_dbl_inner(&beta, &beta);        /* 4 * beta = base.x * (2*base.y)^2 */
    fe_dbl_inner(&t2, &beta);          /* 8 * beta */
    fe_sqr_inner(&t1, &alpha);
    fe_sub_inner(dx, &t1, &t2);

    fe_sub_inner(&t2, &beta, dx);
    fe_mul_inner(&t1, &alpha, &t2);
    fe_sqr_inner(&gamma2, &gamma);
    fe_dbl_inner(&gamma2, &gamma2);
    fe_dbl_inner(&gamma2, &gamma2);
    fe_dbl_inner(&gamma2, &gamma2);    /* 8 * gamma^2 = base.y * (2*base.y)^3 */
    fe_sub_inner(dy, &t1, &gamma2);

    *rx = beta;
    *ry = gamma2;
    fe_dbl_inner(z_out, &base->y);
}

/* Forward co-Z odd-multiples build (Meloni ZADD, 5M + 2S per step plus 1M Z-product). */
static void coz_table_forward(p384_fe *z_out, p384_ge *pts, p384_fe *zr,
                              size_t count, const p384_ge *base) {
    p384_fe dx, dy, rx, ry, z_acc;
    ge_double_coz_init(&dx, &dy, &rx, &ry, &z_acc, base);
    for (size_t i = 1; i < count; ++i) {
        p384_fe h, c, w1, w2, dyd, dd, dw, a1, t, x3, y3;
        fe_sub_inner(&h, &rx, &dx);
        zr[i] = h;
        fe_mul_inner(&z_acc, &z_acc, &h);
        fe_sqr_inner(&c, &h);
        fe_mul_inner(&w1, &rx, &c);
        fe_mul_inner(&w2, &dx, &c);
        fe_sub_inner(&dyd, &ry, &dy);
        fe_sqr_inner(&dd, &dyd);
        fe_sub_inner(&dw, &w1, &w2);
        fe_mul_inner(&a1, &ry, &dw);
        fe_add_inner(&t, &w1, &w2);
        fe_sub_inner(&x3, &dd, &t);
        fe_sub_inner(&t, &w1, &x3);
        fe_mul_inner(&y3, &dyd, &t);
        fe_sub_inner(&y3, &y3, &a1);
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
    return "p384-fast (6x64 Solinas portable C, Antipa 192-bit 4-MSM)";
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
        /* Remainder after dropping 2^384 is < 2^382; adding NC (< 2^190) cannot carry out. */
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
    const int32_t width = 1 << w;
    const int32_t half = width >> 1;
    const uint64_t mask = (uint64_t)(width - 1);
    int len = 0;
    size_t midx = 0;
    int top = 2;
    while (top >= 0 && t[top] == 0)
        --top;
    if (top < 0) {
        if (max_idx) *max_idx = 0;
        return 0;
    }
    int bit = 0;
    while (top >= 0) {
        int word = bit >> 6;
        int off = bit & 63;
        if (word > top)
            break;
        if (((t[word] >> off) & 1ULL) == 0) {
            out[bit++] = 0;
            continue;
        }
        uint64_t win = t[word] >> off;
        if (off + w > 64)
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
                if (k > top)
                    top = k;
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
            while (top >= 0 && t[top] == 0)
                --top;
        }
        out[bit++] = (int16_t)d;
        len = bit;
    }
    if (max_idx) *max_idx = midx;
    return len;
}

static inline void curve_rhs(p384_fe *rhs, const p384_fe *x) {
    p384_fe x2, x3, x2m, x3m;
    fe_sqr_inner(&x2, x);
    fe_mul_inner(&x3, &x2, x);
    fe_dbl_inner(&x2m, x);
    fe_add_inner(&x3m, &x2m, x);
    fe_sub_inner(rhs, &x3, &x3m);
    fe_add_inner(rhs, rhs, &P384_B);
}

static int ge_is_on_curve(const p384_ge *p) {
    if (limbs6_gte(p->x.v, P384_P) || limbs6_gte(p->y.v, P384_P))
        return 0;
    p384_fe rhs, y2, diff;
    curve_rhs(&rhs, &p->x);
    fe_sqr_inner(&y2, &p->y);
    fe_sub_inner(&diff, &y2, &rhs);
    return fe_is_zero_inner(&diff);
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
    if ((int)(y.v[0] & 1ULL) != want_odd)
        fe_neg_inner(&y, &y);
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
    if ((ry.v[0] & 1ULL) == 0)
        fe_neg_inner(&ry, &ry);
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

    p384_ge p_tab[P_TABLE_SIZE], r_tab[P_TABLE_SIZE];
    size_t count_p = l_v2 > 0 ? (max_p + 1) : 0;
    size_t count_r = l_v1 > 0 ? (max_r + 1) : 0;
    build_pair_affine_odd_tables(p_tab, count_p, &p_signed, r_tab, count_r, &neg_r);

    p384_gej acc;
    acc.inf = 1;
    for (int i = top - 1; i >= 0; --i) {
        if (!acc.inf)
            gej_double_var(&acc, &acc);
        if (i < l_s0 && w_s0[i] != 0)
            gej_add_signed_ge(&acc, g_table, w_s0[i]);
        if (i < l_s1 && w_s1[i] != 0)
            gej_add_signed_ge(&acc, g2_table, w_s1[i]);
        if (i < l_v2 && w_v2[i] != 0)
            gej_add_signed_ge(&acc, p_tab, w_v2[i]);
        if (i < l_v1 && w_v1[i] != 0)
            gej_add_signed_ge(&acc, r_tab, w_v1[i]);
    }
    return acc.inf || fe_is_zero_inner(&acc.z);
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
