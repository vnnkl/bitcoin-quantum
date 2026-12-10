/*
 * Variable-time P-521 (secp521r1) Schnorr-core verifier — portable 64-bit C core.
 * Baseline v1: 9x58-bit field arithmetic, Fermat inversion, 519-squaring sqrt,
 * Jacobian a = -3 formulas, 521-bit Strauss-Shamir wNAF (w_P = 5, w_G = 10).
 */
#include "p521_fast.h"

#include <pthread.h>
#include <string.h>

#define P521_M58 0x03ffffffffffffffULL
#define P521_M57 0x01ffffffffffffffULL

#if defined(__SIZEOF_INT128__) && !defined(P521_NO_INT128)
__extension__ typedef unsigned __int128 p521_u128;

static inline p521_u128 u128_mul64(uint64_t a, uint64_t b) {
    return (p521_u128)a * (p521_u128)b;
}
static inline void u128_add_mul(p521_u128 *acc, uint64_t a, uint64_t b) {
    *acc += (p521_u128)a * (p521_u128)b;
}
static inline void u128_add(p521_u128 *acc, p521_u128 v) {
    *acc += v;
}
static inline uint64_t u128_lo(p521_u128 v) {
    return (uint64_t)v;
}
static inline p521_u128 u128_shr(p521_u128 v, unsigned s) {
    return v >> s;
}
static inline p521_u128 u128_from64(uint64_t v) {
    return (p521_u128)v;
}
#else
typedef struct {
    uint64_t lo;
    uint64_t hi;
} p521_u128;

static inline p521_u128 u128_from64(uint64_t v) {
    p521_u128 r = {v, 0};
    return r;
}
static inline void u128_add(p521_u128 *acc, p521_u128 v) {
    uint64_t lo = acc->lo + v.lo;
    acc->hi += v.hi + (lo < acc->lo);
    acc->lo = lo;
}
static inline p521_u128 u128_mul64(uint64_t a, uint64_t b) {
    uint64_t al = (uint32_t)a, ah = a >> 32;
    uint64_t bl = (uint32_t)b, bh = b >> 32;
    uint64_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    uint64_t mid = (ll >> 32) + (uint32_t)lh + (uint32_t)hl;
    p521_u128 r;
    r.lo = (uint32_t)ll | (mid << 32);
    r.hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
    return r;
}
static inline void u128_add_mul(p521_u128 *acc, uint64_t a, uint64_t b) {
    u128_add(acc, u128_mul64(a, b));
}
static inline uint64_t u128_lo(p521_u128 v) {
    return v.lo;
}
static inline p521_u128 u128_shr(p521_u128 v, unsigned s) {
    p521_u128 r;
    r.lo = (v.lo >> s) | (v.hi << (64 - s));
    r.hi = v.hi >> s;
    return r;
}
#endif

/* Curve parameter b and base point G of secp521r1 in radix-2^58. */
static const p521_fe P521_B = {{
    0x3451fd46b503f00ULL, 0x0f7e20f4b0d3c7bULL, 0x00bd3bb1bf07357ULL,
    0x147b1fa4dec594bULL, 0x18ef109e1561939ULL, 0x26cc57cee2d2264ULL,
    0x0540eea2da725b9ULL, 0x2687e4a688682daULL, 0x051953eb9618e1cULL
}};

static const p521_ge P521_G = {
    {{
        0x17e7e31c2e5bd66ULL, 0x22cf0615a90a6feULL, 0x0127a2ffa8de334ULL,
        0x1dfbf9d64a3f877ULL, 0x06b4d3dbaa14b5eULL, 0x14fed487e0a2bd8ULL,
        0x15b4429c6481390ULL, 0x3a73678fb2d988eULL, 0x0c6858e06b70404ULL
    }},
    {{
        0x0be94769fd16650ULL, 0x31c21a89cb09022ULL, 0x39013fad0761353ULL,
        0x2657bd099031542ULL, 0x3273e662c97ee72ULL, 0x1e6d11a05ebef45ULL,
        0x3d1bd998f544495ULL, 0x3001172297ed0b1ULL, 0x11839296a789a3bULL
    }}
};

/* Group order n in little-endian 64-bit limbs. */
static const uint64_t P521_N[9] = {
    0xbb6fb71e91386409ULL, 0x3bb5c9b8899c47aeULL, 0x7fcc0148f709a5d0ULL,
    0x51868783bf2f966bULL, 0xfffffffffffffffaULL, 0xffffffffffffffffULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0x00000000000001ffULL
};

static inline uint64_t load_be64(const unsigned char p[8]) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static inline void store_be64(unsigned char p[8], uint64_t v) {
    p[0] = (unsigned char)(v >> 56);
    p[1] = (unsigned char)(v >> 48);
    p[2] = (unsigned char)(v >> 40);
    p[3] = (unsigned char)(v >> 32);
    p[4] = (unsigned char)(v >> 24);
    p[5] = (unsigned char)(v >> 16);
    p[6] = (unsigned char)(v >> 8);
    p[7] = (unsigned char)v;
}

/* Reduce arbitrary uint64_t limbs so v[0..7] <= P521_M58 and v[8] <= P521_M57 (result in [0, p]). */
static inline void fe_reduce_full(p521_fe *r) {
    uint64_t c = r->v[8] >> 57;
    r->v[8] &= P521_M57;
    for (int i = 0; i < 8; ++i) {
        uint64_t lo = r->v[i] & P521_M58;
        uint64_t hi = r->v[i] >> 58;
        uint64_t s = lo + c;
        r->v[i] = s & P521_M58;
        c = hi + (s >> 58);
    }
    uint64_t s8 = r->v[8] + c;
    r->v[8] = s8 & P521_M57;
    c = s8 >> 57;
    for (int i = 0; i < 8; ++i) {
        uint64_t s = r->v[i] + c;
        r->v[i] = s & P521_M58;
        c = s >> 58;
    }
    r->v[8] += c;
}

/* Fast weak reduction when v[i] < 2^63: output satisfies v[0..7] <= 2^58, v[8] < 2^57. */
static inline void fe_reduce_fast(p521_fe *r) {
    uint64_t c = r->v[8] >> 57;
    r->v[8] &= P521_M57;
    uint64_t t;
    t = r->v[0] + c; r->v[0] = t & P521_M58; c = t >> 58;
    t = r->v[1] + c; r->v[1] = t & P521_M58; c = t >> 58;
    t = r->v[2] + c; r->v[2] = t & P521_M58; c = t >> 58;
    t = r->v[3] + c; r->v[3] = t & P521_M58; c = t >> 58;
    t = r->v[4] + c; r->v[4] = t & P521_M58; c = t >> 58;
    t = r->v[5] + c; r->v[5] = t & P521_M58; c = t >> 58;
    t = r->v[6] + c; r->v[6] = t & P521_M58; c = t >> 58;
    t = r->v[7] + c; r->v[7] = t & P521_M58; c = t >> 58;
    t = r->v[8] + c; r->v[8] = t & P521_M57;
    r->v[0] += t >> 57;
}

static inline void fe_normalize_inner(p521_fe *r) {
    fe_reduce_full(r);
    if (r->v[0] == P521_M58 && r->v[1] == P521_M58 && r->v[2] == P521_M58 &&
        r->v[3] == P521_M58 && r->v[4] == P521_M58 && r->v[5] == P521_M58 &&
        r->v[6] == P521_M58 && r->v[7] == P521_M58 && r->v[8] == P521_M57) {
        memset(r, 0, sizeof(*r));
    }
}

static inline void fe_set_one(p521_fe *r) {
    memset(r, 0, sizeof(*r));
    r->v[0] = 1;
}

static inline void fe_add_raw(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    for (int i = 0; i < 9; ++i)
        r->v[i] = a->v[i] + b->v[i];
}

/* r = a + bias*p - b; caller ensures b->v[0..7] <= bias*P521_M58 and b->v[8] <= bias*P521_M57. */
static inline void fe_sub_bias(p521_fe *r, const p521_fe *a, const p521_fe *b, uint64_t bias) {
    const uint64_t b58 = bias * P521_M58;
    const uint64_t b57 = bias * P521_M57;
    for (int i = 0; i < 8; ++i)
        r->v[i] = a->v[i] + b58 - b->v[i];
    r->v[8] = a->v[8] + b57 - b->v[8];
}

static inline void fe_neg_bias(p521_fe *r, const p521_fe *a, uint64_t bias) {
    const uint64_t b58 = bias * P521_M58;
    const uint64_t b57 = bias * P521_M57;
    for (int i = 0; i < 8; ++i)
        r->v[i] = b58 - a->v[i];
    r->v[8] = b57 - a->v[8];
}

static inline void fe_scale(p521_fe *r, const p521_fe *a, uint64_t k) {
    for (int i = 0; i < 9; ++i)
        r->v[i] = a->v[i] * k;
}

static inline void fe_carry_u128(p521_fe *r, p521_u128 t[9]) {
    p521_u128 c = u128_shr(t[8], 57);
    uint64_t r8 = u128_lo(t[8]) & P521_M57;
    uint64_t out[9];
    for (int i = 0; i < 8; ++i) {
        u128_add(&t[i], c);
        out[i] = u128_lo(t[i]) & P521_M58;
        c = u128_shr(t[i], 58);
    }
    u128_add(&c, u128_from64(r8));
    out[8] = u128_lo(c) & P521_M57;
    uint64_t c8 = u128_lo(u128_shr(c, 57));
    out[0] += c8;
    out[1] += out[0] >> 58;
    out[0] &= P521_M58;
    for (int i = 0; i < 9; ++i)
        r->v[i] = out[i];
}

/*
 * Requires a.v[0..7] <= ma*2^58, a.v[8] <= ma*2^57, b.v[0..7] <= mb*2^58, b.v[8] <= mb*2^57
 * with ma*mb <= 64 and mb <= 8. Output has v[0..7] <= 2^58 and v[8] < 2^57.
 */
static void fe_mul_inner(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    const uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], a4 = a->v[4];
    const uint64_t a5 = a->v[5], a6 = a->v[6], a7 = a->v[7], a8 = a->v[8];
    const uint64_t b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3], b4 = b->v[4];
    const uint64_t b5 = b->v[5], b6 = b->v[6], b7 = b->v[7], b8 = b->v[8];
    const uint64_t b1_2 = b1 * 2, b2_2 = b2 * 2, b3_2 = b3 * 2, b4_2 = b4 * 2;
    const uint64_t b5_2 = b5 * 2, b6_2 = b6 * 2, b7_2 = b7 * 2, b8_2 = b8 * 2;
    p521_u128 t[9];

    t[0] = u128_mul64(a0, b0);
    u128_add_mul(&t[0], a1, b8_2); u128_add_mul(&t[0], a2, b7_2); u128_add_mul(&t[0], a3, b6_2);
    u128_add_mul(&t[0], a4, b5_2); u128_add_mul(&t[0], a5, b4_2); u128_add_mul(&t[0], a6, b3_2);
    u128_add_mul(&t[0], a7, b2_2); u128_add_mul(&t[0], a8, b1_2);

    t[1] = u128_mul64(a0, b1);
    u128_add_mul(&t[1], a1, b0);   u128_add_mul(&t[1], a2, b8_2); u128_add_mul(&t[1], a3, b7_2);
    u128_add_mul(&t[1], a4, b6_2); u128_add_mul(&t[1], a5, b5_2); u128_add_mul(&t[1], a6, b4_2);
    u128_add_mul(&t[1], a7, b3_2); u128_add_mul(&t[1], a8, b2_2);

    t[2] = u128_mul64(a0, b2);
    u128_add_mul(&t[2], a1, b1);   u128_add_mul(&t[2], a2, b0);   u128_add_mul(&t[2], a3, b8_2);
    u128_add_mul(&t[2], a4, b7_2); u128_add_mul(&t[2], a5, b6_2); u128_add_mul(&t[2], a6, b5_2);
    u128_add_mul(&t[2], a7, b4_2); u128_add_mul(&t[2], a8, b3_2);

    t[3] = u128_mul64(a0, b3);
    u128_add_mul(&t[3], a1, b2);   u128_add_mul(&t[3], a2, b1);   u128_add_mul(&t[3], a3, b0);
    u128_add_mul(&t[3], a4, b8_2); u128_add_mul(&t[3], a5, b7_2); u128_add_mul(&t[3], a6, b6_2);
    u128_add_mul(&t[3], a7, b5_2); u128_add_mul(&t[3], a8, b4_2);

    t[4] = u128_mul64(a0, b4);
    u128_add_mul(&t[4], a1, b3);   u128_add_mul(&t[4], a2, b2);   u128_add_mul(&t[4], a3, b1);
    u128_add_mul(&t[4], a4, b0);   u128_add_mul(&t[4], a5, b8_2); u128_add_mul(&t[4], a6, b7_2);
    u128_add_mul(&t[4], a7, b6_2); u128_add_mul(&t[4], a8, b5_2);

    t[5] = u128_mul64(a0, b5);
    u128_add_mul(&t[5], a1, b4);   u128_add_mul(&t[5], a2, b3);   u128_add_mul(&t[5], a3, b2);
    u128_add_mul(&t[5], a4, b1);   u128_add_mul(&t[5], a5, b0);   u128_add_mul(&t[5], a6, b8_2);
    u128_add_mul(&t[5], a7, b7_2); u128_add_mul(&t[5], a8, b6_2);

    t[6] = u128_mul64(a0, b6);
    u128_add_mul(&t[6], a1, b5);   u128_add_mul(&t[6], a2, b4);   u128_add_mul(&t[6], a3, b3);
    u128_add_mul(&t[6], a4, b2);   u128_add_mul(&t[6], a5, b1);   u128_add_mul(&t[6], a6, b0);
    u128_add_mul(&t[6], a7, b8_2); u128_add_mul(&t[6], a8, b7_2);

    t[7] = u128_mul64(a0, b7);
    u128_add_mul(&t[7], a1, b6);   u128_add_mul(&t[7], a2, b5);   u128_add_mul(&t[7], a3, b4);
    u128_add_mul(&t[7], a4, b3);   u128_add_mul(&t[7], a5, b2);   u128_add_mul(&t[7], a6, b1);
    u128_add_mul(&t[7], a7, b0);   u128_add_mul(&t[7], a8, b8_2);

    t[8] = u128_mul64(a0, b8);
    u128_add_mul(&t[8], a1, b7);   u128_add_mul(&t[8], a2, b6);   u128_add_mul(&t[8], a3, b5);
    u128_add_mul(&t[8], a4, b4);   u128_add_mul(&t[8], a5, b3);   u128_add_mul(&t[8], a6, b2);
    u128_add_mul(&t[8], a7, b1);   u128_add_mul(&t[8], a8, b0);

    fe_carry_u128(r, t);
}

/* Requires a.v[0..7] <= 8*2^58, a.v[8] <= 8*2^57. Output has v[0..7] <= 2^58, v[8] < 2^57. */
static void fe_sqr_inner(p521_fe *r, const p521_fe *a) {
    const uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], a4 = a->v[4];
    const uint64_t a5 = a->v[5], a6 = a->v[6], a7 = a->v[7], a8 = a->v[8];
    const uint64_t d0 = a0 * 2, d1 = a1 * 2, d2 = a2 * 2, d3 = a3 * 2;
    const uint64_t d5 = a5 * 2, d6 = a6 * 2, d7 = a7 * 2, d8 = a8 * 2;
    const uint64_t q5 = a5 * 4, q6 = a6 * 4, q7 = a7 * 4, q8 = a8 * 4;
    p521_u128 t[9];

    t[0] = u128_mul64(a0, a0);
    u128_add_mul(&t[0], a1, q8); u128_add_mul(&t[0], a2, q7);
    u128_add_mul(&t[0], a3, q6); u128_add_mul(&t[0], a4, q5);

    t[1] = u128_mul64(d0, a1);
    u128_add_mul(&t[1], a2, q8); u128_add_mul(&t[1], a3, q7);
    u128_add_mul(&t[1], a4, q6); u128_add_mul(&t[1], d5, a5);

    t[2] = u128_mul64(d0, a2);
    u128_add_mul(&t[2], a1, a1); u128_add_mul(&t[2], a3, q8);
    u128_add_mul(&t[2], a4, q7); u128_add_mul(&t[2], a5, q6);

    t[3] = u128_mul64(d0, a3);
    u128_add_mul(&t[3], d1, a2); u128_add_mul(&t[3], a4, q8);
    u128_add_mul(&t[3], a5, q7); u128_add_mul(&t[3], d6, a6);

    t[4] = u128_mul64(d0, a4);
    u128_add_mul(&t[4], d1, a3); u128_add_mul(&t[4], a2, a2);
    u128_add_mul(&t[4], a5, q8); u128_add_mul(&t[4], a6, q7);

    t[5] = u128_mul64(d0, a5);
    u128_add_mul(&t[5], d1, a4); u128_add_mul(&t[5], d2, a3);
    u128_add_mul(&t[5], a6, q8); u128_add_mul(&t[5], d7, a7);

    t[6] = u128_mul64(d0, a6);
    u128_add_mul(&t[6], d1, a5); u128_add_mul(&t[6], d2, a4);
    u128_add_mul(&t[6], a3, a3); u128_add_mul(&t[6], a7, q8);

    t[7] = u128_mul64(d0, a7);
    u128_add_mul(&t[7], d1, a6); u128_add_mul(&t[7], d2, a5);
    u128_add_mul(&t[7], d3, a4); u128_add_mul(&t[7], d8, a8);

    t[8] = u128_mul64(d0, a8);
    u128_add_mul(&t[8], d1, a7); u128_add_mul(&t[8], d2, a6);
    u128_add_mul(&t[8], d3, a5); u128_add_mul(&t[8], a4, a4);

    fe_carry_u128(r, t);
}

static void fe_sqrn(p521_fe *r, const p521_fe *a, int n) {
    fe_sqr_inner(r, a);
    for (int i = 1; i < n; ++i)
        fe_sqr_inner(r, r);
}

/* Fermat inversion mod p = 2^521 - 1: a^(p - 2) = a^(2^521 - 3). Maps 0 to 0. */
static void fe_inv_inner(p521_fe *r, const p521_fe *a) {
    p521_fe x2, x3, x4, x8, x16, x32, x64, x128, x256, x512, t;
    fe_sqr_inner(&t, a);
    fe_mul_inner(&x2, &t, a);       /* 2^2 - 1 */
    fe_sqr_inner(&t, &x2);
    fe_mul_inner(&x3, &t, a);       /* 2^3 - 1 */
    fe_sqr_inner(&t, &x3);
    fe_mul_inner(&x4, &t, a);       /* 2^4 - 1 */
    fe_sqrn(&t, &x4, 4);
    fe_mul_inner(&x8, &t, &x4);     /* 2^8 - 1 */
    fe_sqrn(&t, &x8, 8);
    fe_mul_inner(&x16, &t, &x8);    /* 2^16 - 1 */
    fe_sqrn(&t, &x16, 16);
    fe_mul_inner(&x32, &t, &x16);   /* 2^32 - 1 */
    fe_sqrn(&t, &x32, 32);
    fe_mul_inner(&x64, &t, &x32);   /* 2^64 - 1 */
    fe_sqrn(&t, &x64, 64);
    fe_mul_inner(&x128, &t, &x64);  /* 2^128 - 1 */
    fe_sqrn(&t, &x128, 128);
    fe_mul_inner(&x256, &t, &x128); /* 2^256 - 1 */
    fe_sqrn(&t, &x256, 256);
    fe_mul_inner(&x512, &t, &x256); /* 2^512 - 1 */
    fe_sqrn(&t, &x512, 4);
    fe_mul_inner(&t, &t, &x4);      /* 2^516 - 1 */
    fe_sqrn(&t, &t, 3);
    fe_mul_inner(&t, &t, &x3);      /* 2^519 - 1 */
    fe_sqrn(&t, &t, 2);
    fe_mul_inner(r, &t, a);         /* 2^521 - 3 */
}

/* Public field wrappers. */
int p521_fe_from_bytes(p521_fe *r, const unsigned char in[P521_FIELD_BYTES]) {
    if (in[0] > 1)
        return 0;
    uint64_t w0 = load_be64(in + 58);
    uint64_t w1 = load_be64(in + 50);
    uint64_t w2 = load_be64(in + 42);
    uint64_t w3 = load_be64(in + 34);
    uint64_t w4 = load_be64(in + 26);
    uint64_t w5 = load_be64(in + 18);
    uint64_t w6 = load_be64(in + 10);
    uint64_t w7 = load_be64(in + 2);
    uint64_t w8 = ((uint64_t)in[0] << 8) | (uint64_t)in[1];

    r->v[0] = w0 & P521_M58;
    r->v[1] = ((w0 >> 58) | (w1 << 6)) & P521_M58;
    r->v[2] = ((w1 >> 52) | (w2 << 12)) & P521_M58;
    r->v[3] = ((w2 >> 46) | (w3 << 18)) & P521_M58;
    r->v[4] = ((w3 >> 40) | (w4 << 24)) & P521_M58;
    r->v[5] = ((w4 >> 34) | (w5 << 30)) & P521_M58;
    r->v[6] = ((w5 >> 28) | (w6 << 36)) & P521_M58;
    r->v[7] = ((w6 >> 22) | (w7 << 42)) & P521_M58;
    r->v[8] = (w7 >> 16) | (w8 << 48);

    if (r->v[0] == P521_M58 && r->v[1] == P521_M58 && r->v[2] == P521_M58 &&
        r->v[3] == P521_M58 && r->v[4] == P521_M58 && r->v[5] == P521_M58 &&
        r->v[6] == P521_M58 && r->v[7] == P521_M58 && r->v[8] == P521_M57)
        return 0;
    return 1;
}

void p521_fe_to_bytes(unsigned char out[P521_FIELD_BYTES], const p521_fe *a) {
    p521_fe t = *a;
    fe_normalize_inner(&t);
    uint64_t w0 = t.v[0] | (t.v[1] << 58);
    uint64_t w1 = (t.v[1] >> 6) | (t.v[2] << 52);
    uint64_t w2 = (t.v[2] >> 12) | (t.v[3] << 46);
    uint64_t w3 = (t.v[3] >> 18) | (t.v[4] << 40);
    uint64_t w4 = (t.v[4] >> 24) | (t.v[5] << 34);
    uint64_t w5 = (t.v[5] >> 30) | (t.v[6] << 28);
    uint64_t w6 = (t.v[6] >> 36) | (t.v[7] << 22);
    uint64_t w7 = (t.v[7] >> 42) | (t.v[8] << 16);
    uint64_t w8 = t.v[8] >> 48;
    out[0] = (unsigned char)(w8 >> 8);
    out[1] = (unsigned char)w8;
    store_be64(out + 2, w7);
    store_be64(out + 10, w6);
    store_be64(out + 18, w5);
    store_be64(out + 26, w4);
    store_be64(out + 34, w3);
    store_be64(out + 42, w2);
    store_be64(out + 50, w1);
    store_be64(out + 58, w0);
}

void p521_fe_reduce(p521_fe *r) { fe_reduce_full(r); }
void p521_fe_normalize(p521_fe *r) { fe_normalize_inner(r); }

int p521_fe_is_zero(const p521_fe *a) {
    p521_fe t = *a;
    fe_normalize_inner(&t);
    return (t.v[0] | t.v[1] | t.v[2] | t.v[3] | t.v[4] |
            t.v[5] | t.v[6] | t.v[7] | t.v[8]) == 0;
}

int p521_fe_is_odd(const p521_fe *a) {
    p521_fe t = *a;
    fe_normalize_inner(&t);
    return (int)(t.v[0] & 1ULL);
}

int p521_fe_equal(const p521_fe *a, const p521_fe *b) {
    p521_fe ta = *a, tb = *b;
    fe_normalize_inner(&ta);
    fe_normalize_inner(&tb);
    uint64_t diff = 0;
    for (int i = 0; i < 9; ++i)
        diff |= ta.v[i] ^ tb.v[i];
    return diff == 0;
}

void p521_fe_add(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_fe ta = *a, tb = *b;
    fe_reduce_full(&ta);
    fe_reduce_full(&tb);
    fe_add_raw(r, &ta, &tb);
    fe_reduce_full(r);
}

void p521_fe_sub(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_fe ta = *a, tb = *b;
    fe_reduce_full(&ta);
    fe_reduce_full(&tb);
    fe_sub_bias(r, &ta, &tb, 1);
    fe_reduce_full(r);
}

void p521_fe_neg(p521_fe *r, const p521_fe *a) {
    p521_fe ta = *a;
    fe_reduce_full(&ta);
    fe_neg_bias(r, &ta, 1);
    fe_reduce_full(r);
}

void p521_fe_mul(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_fe ta = *a, tb = *b;
    fe_reduce_full(&ta);
    fe_reduce_full(&tb);
    fe_mul_inner(r, &ta, &tb);
    fe_reduce_full(r);
}

void p521_fe_sqr(p521_fe *r, const p521_fe *a) {
    p521_fe ta = *a;
    fe_reduce_full(&ta);
    fe_sqr_inner(r, &ta);
    fe_reduce_full(r);
}

void p521_fe_inv(p521_fe *r, const p521_fe *a) {
    p521_fe ta = *a;
    fe_reduce_full(&ta);
    fe_inv_inner(r, &ta);
    fe_normalize_inner(r);
}

/* For p = 2^521 - 1, (p + 1) / 4 = 2^519, so sqrt(a) = a^(2^519) when a is a residue. */
static int fe_sqrt_inner(p521_fe *r, const p521_fe *a) {
    p521_fe cand, chk;
    fe_sqrn(&cand, a, 519);
    fe_sqr_inner(&chk, &cand);
    if (!p521_fe_equal(&chk, a))
        return 0;
    fe_normalize_inner(&cand);
    *r = cand;
    return 1;
}

int p521_fe_sqrt(p521_fe *r, const p521_fe *a) {
    p521_fe ta = *a;
    fe_reduce_full(&ta);
    return fe_sqrt_inner(r, &ta);
}

/* Jacobian point (X/Z^2, Y/Z^3). Invariant: coordinates satisfy v[0..7] <= 2^58, v[8] < 2^57. */
typedef struct {
    p521_fe x, y, z;
    int inf;
} p521_gej;

/* dbl-2001-b for a = -3 (3M + 5S). Safe when r == a. */
static void gej_double_var(p521_gej *r, const p521_gej *a) {
    if (a->inf || p521_fe_is_zero(&a->y)) {
        r->inf = 1;
        return;
    }
    p521_fe delta, gamma, beta, alpha, t1, t2, gamma2, x3, y3, z3;
    fe_sqr_inner(&delta, &a->z);
    fe_sqr_inner(&gamma, &a->y);
    fe_mul_inner(&beta, &a->x, &gamma);
    fe_sub_bias(&t1, &a->x, &delta, 2);
    fe_add_raw(&t2, &a->x, &delta);
    fe_mul_inner(&alpha, &t1, &t2);
    fe_scale(&alpha, &alpha, 3);
    fe_sqr_inner(&t1, &alpha);
    fe_scale(&t2, &beta, 8);
    fe_sub_bias(&x3, &t1, &t2, 9);
    fe_reduce_fast(&x3);

    fe_scale(&t1, &beta, 4);
    fe_sub_bias(&t2, &t1, &x3, 2);
    fe_mul_inner(&t1, &alpha, &t2);
    fe_sqr_inner(&gamma2, &gamma);
    fe_scale(&t2, &gamma2, 8);
    fe_sub_bias(&y3, &t1, &t2, 9);
    fe_reduce_fast(&y3);

    fe_add_raw(&t1, &a->y, &a->z);
    fe_sqr_inner(&t2, &t1);
    fe_add_raw(&t1, &gamma, &delta);
    fe_sub_bias(&z3, &t2, &t1, 3);
    fe_reduce_fast(&z3);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

/* madd-2007-bl (7M + 4S). Safe when r == a. */
static void gej_add_ge_var(p521_gej *r, const p521_gej *a, const p521_ge *b) {
    if (a->inf) {
        r->x = b->x;
        r->y = b->y;
        fe_set_one(&r->z);
        r->inf = 0;
        return;
    }
    p521_fe z1z1, u2, s2, h, rr, hh, iv, jv, vv, t1, t2, x3, y3, z3;
    fe_sqr_inner(&z1z1, &a->z);
    fe_mul_inner(&u2, &b->x, &z1z1);
    fe_mul_inner(&t1, &a->z, &z1z1);
    fe_mul_inner(&s2, &b->y, &t1);
    fe_sub_bias(&h, &u2, &a->x, 2);
    fe_sub_bias(&rr, &s2, &a->y, 2);
    if (p521_fe_is_zero(&h)) {
        if (p521_fe_is_zero(&rr))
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
    fe_sub_bias(&x3, &t1, &t2, 4);
    fe_reduce_fast(&x3);

    fe_sub_bias(&t1, &vv, &x3, 2);
    fe_mul_inner(&t2, &rr, &t1);
    fe_mul_inner(&t1, &a->y, &jv);
    fe_scale(&t1, &t1, 2);
    fe_sub_bias(&y3, &t2, &t1, 3);
    fe_reduce_fast(&y3);

    fe_add_raw(&t1, &a->z, &h);
    fe_sqr_inner(&t2, &t1);
    fe_add_raw(&t1, &z1z1, &hh);
    fe_sub_bias(&z3, &t2, &t1, 3);
    fe_reduce_fast(&z3);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

/* add-2007-bl (11M + 5S). Safe when r == a or r == b. */
static void gej_add_var(p521_gej *r, const p521_gej *a, const p521_gej *b) {
    if (a->inf) { *r = *b; return; }
    if (b->inf) { *r = *a; return; }
    p521_fe z1z1, z2z2, u1, u2, s1, s2, h, iv, jv, rr, vv, t1, t2, x3, y3, z3;
    fe_sqr_inner(&z1z1, &a->z);
    fe_sqr_inner(&z2z2, &b->z);
    fe_mul_inner(&u1, &a->x, &z2z2);
    fe_mul_inner(&u2, &b->x, &z1z1);
    fe_mul_inner(&t1, &b->z, &z2z2);
    fe_mul_inner(&s1, &a->y, &t1);
    fe_mul_inner(&t1, &a->z, &z1z1);
    fe_mul_inner(&s2, &b->y, &t1);
    fe_sub_bias(&h, &u2, &u1, 2);
    fe_sub_bias(&rr, &s2, &s1, 2);
    if (p521_fe_is_zero(&h)) {
        if (p521_fe_is_zero(&rr))
            gej_double_var(r, a);
        else
            r->inf = 1;
        return;
    }
    fe_scale(&t1, &h, 2);
    fe_sqr_inner(&iv, &t1);
    fe_mul_inner(&jv, &h, &iv);
    fe_scale(&rr, &rr, 2);
    fe_mul_inner(&vv, &u1, &iv);

    fe_sqr_inner(&t1, &rr);
    fe_scale(&t2, &vv, 2);
    fe_add_raw(&t2, &t2, &jv);
    fe_sub_bias(&x3, &t1, &t2, 4);
    fe_reduce_fast(&x3);

    fe_sub_bias(&t1, &vv, &x3, 2);
    fe_mul_inner(&t2, &rr, &t1);
    fe_mul_inner(&t1, &s1, &jv);
    fe_scale(&t1, &t1, 2);
    fe_sub_bias(&y3, &t2, &t1, 3);
    fe_reduce_fast(&y3);

    fe_add_raw(&t1, &a->z, &b->z);
    fe_sqr_inner(&t2, &t1);
    fe_add_raw(&t1, &z1z1, &z2z2);
    fe_sub_bias(&t2, &t2, &t1, 3);
    fe_mul_inner(&z3, &t2, &h);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

static inline void ge_neg(p521_ge *r, const p521_ge *a) {
    r->x = a->x;
    fe_neg_bias(&r->y, &a->y, 1);
    fe_reduce_fast(&r->y);
}

static inline void gej_neg(p521_gej *r, const p521_gej *a) {
    r->x = a->x;
    fe_neg_bias(&r->y, &a->y, 2);
    fe_reduce_fast(&r->y);
    r->z = a->z;
    r->inf = a->inf;
}

/* Precomputed odd multiples of G: [1*G, 3*G, ..., (2*G_TABLE_SIZE - 1)*G]. */
#define W_G 10
#define G_TABLE_SIZE (1 << (W_G - 2))
#define W_P 5
#define P_TABLE_SIZE (1 << (W_P - 2))

static p521_ge g_table[G_TABLE_SIZE];
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static void build_affine_odd_table(p521_ge *out, size_t count, const p521_ge *base) {
    p521_gej cur, dbl;
    p521_fe zprod[G_TABLE_SIZE];
    p521_gej pts[G_TABLE_SIZE];

    out[0] = *base;
    if (count == 1)
        return;
    cur.x = base->x;
    cur.y = base->y;
    fe_set_one(&cur.z);
    cur.inf = 0;
    gej_double_var(&dbl, &cur);

    pts[0] = cur;
    fe_set_one(&zprod[0]);
    for (size_t i = 1; i < count; ++i) {
        gej_add_var(&pts[i], &pts[i - 1], &dbl);
        fe_mul_inner(&zprod[i], &zprod[i - 1], &pts[i].z);
    }
    p521_fe inv_all;
    fe_inv_inner(&inv_all, &zprod[count - 1]);
    for (size_t i = count - 1; i >= 1; --i) {
        p521_fe zi, zi2, zi3;
        fe_mul_inner(&zi, &inv_all, &zprod[i - 1]);
        fe_mul_inner(&inv_all, &inv_all, &pts[i].z);
        fe_sqr_inner(&zi2, &zi);
        fe_mul_inner(&zi3, &zi2, &zi);
        fe_mul_inner(&out[i].x, &pts[i].x, &zi2);
        fe_mul_inner(&out[i].y, &pts[i].y, &zi3);
        fe_normalize_inner(&out[i].x);
        fe_normalize_inner(&out[i].y);
    }
}

static void init_tables(void) {
    build_affine_odd_table(g_table, G_TABLE_SIZE, &P521_G);
}

void p521_fast_init(void) {
    pthread_once(&g_once, init_tables);
}

const char *p521_fast_version(void) {
    return "p521-fast v1 (9x58 portable C, 521-bit Strauss wNAF)";
}

/* Parse canonical scalar in [0, n - 1] into 9 little-endian 64-bit limbs. */
static int scalar_from_bytes(uint64_t s[9], const unsigned char in[P521_FIELD_BYTES]) {
    if (in[0] > 1)
        return 0;
    s[0] = load_be64(in + 58);
    s[1] = load_be64(in + 50);
    s[2] = load_be64(in + 42);
    s[3] = load_be64(in + 34);
    s[4] = load_be64(in + 26);
    s[5] = load_be64(in + 18);
    s[6] = load_be64(in + 10);
    s[7] = load_be64(in + 2);
    s[8] = ((uint64_t)in[0] << 8) | (uint64_t)in[1];
    for (int i = 8; i >= 0; --i) {
        if (s[i] < P521_N[i])
            return 1;
        if (s[i] > P521_N[i])
            return 0;
    }
    return 0; /* s == n */
}

/* Compute width-w wNAF of non-negative 521-bit scalar s. Returns length (0 if s == 0). */
static int scalar_wnaf(int16_t out[522], const uint64_t s[9], int w) {
    uint64_t t[10];
    memcpy(t, s, 9 * sizeof(uint64_t));
    t[9] = 0;
    const int32_t width = 1 << w;
    const int32_t half = width >> 1;
    const uint64_t mask = (uint64_t)(width - 1);
    int len = 0;
    int top = 8;
    while (top >= 0 && t[top] == 0)
        --top;
    if (top < 0)
        return 0;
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
            /* Add (-d) * 2^bit to t. */
            uint64_t add = (uint64_t)(-d);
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
            /* Subtract d * 2^bit from t (guaranteed <= remaining value). */
            uint64_t sub = (uint64_t)d;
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
    return len;
}

static int fe_is_canonical(const p521_fe *a) {
    for (int i = 0; i < 8; ++i)
        if (a->v[i] > P521_M58)
            return 0;
    if (a->v[8] > P521_M57)
        return 0;
    if (a->v[0] == P521_M58 && a->v[1] == P521_M58 && a->v[2] == P521_M58 &&
        a->v[3] == P521_M58 && a->v[4] == P521_M58 && a->v[5] == P521_M58 &&
        a->v[6] == P521_M58 && a->v[7] == P521_M58 && a->v[8] == P521_M57)
        return 0;
    return 1;
}

static int ge_is_on_curve(const p521_ge *p) {
    if (!fe_is_canonical(&p->x) || !fe_is_canonical(&p->y))
        return 0;
    p521_fe x2, x3, x3m, rhs, y2;
    fe_sqr_inner(&x2, &p->x);
    fe_mul_inner(&x3, &x2, &p->x);
    fe_scale(&x3m, &p->x, 3);
    fe_sub_bias(&rhs, &x3, &x3m, 4);
    fe_add_raw(&rhs, &rhs, &P521_B);
    fe_sqr_inner(&y2, &p->y);
    return p521_fe_equal(&y2, &rhs);
}

int p521_parse_compressed(p521_ge *out, const unsigned char in[P521_COMPRESSED_BYTES]) {
    if (in[0] != 0x02 && in[0] != 0x03)
        return 0;
    p521_fe x, x2, x3, x3m, rhs, y;
    if (!p521_fe_from_bytes(&x, in + 1))
        return 0;
    fe_sqr_inner(&x2, &x);
    fe_mul_inner(&x3, &x2, &x);
    fe_scale(&x3m, &x, 3);
    fe_sub_bias(&rhs, &x3, &x3m, 4);
    fe_add_raw(&rhs, &rhs, &P521_B);
    fe_reduce_fast(&rhs);
    if (!fe_sqrt_inner(&y, &rhs))
        return 0;
    int want_odd = in[0] & 1;
    if ((int)(y.v[0] & 1ULL) != want_odd) {
        fe_neg_bias(&y, &y, 1);
        fe_normalize_inner(&y);
    }
    out->x = x;
    out->y = y;
    return 1;
}

int p521_schnorr_core_verify(const p521_ge *pub,
                             const unsigned char rx_bytes[P521_FIELD_BYTES],
                             const unsigned char s_bytes[P521_FIELD_BYTES],
                             const unsigned char e_bytes[P521_FIELD_BYTES]) {
    p521_fast_init();
    p521_fe rx;
    uint64_t s[9], e[9];
    if (!p521_fe_from_bytes(&rx, rx_bytes) ||
        !scalar_from_bytes(s, s_bytes) ||
        !scalar_from_bytes(e, e_bytes))
        return 0;

    if (!ge_is_on_curve(pub))
        return 0;
    p521_ge neg_p;
    ge_neg(&neg_p, pub);

    int16_t wnaf_s[522], wnaf_e[522];
    int len_s = scalar_wnaf(wnaf_s, s, W_G);
    int len_e = scalar_wnaf(wnaf_e, e, W_P);
    int top = len_s > len_e ? len_s : len_e;
    if (top == 0)
        return 0; /* point at infinity */

    p521_gej p_tab[P_TABLE_SIZE];
    if (len_e > 0) {
        p521_gej dbl;
        p_tab[0].x = neg_p.x;
        p_tab[0].y = neg_p.y;
        fe_set_one(&p_tab[0].z);
        p_tab[0].inf = 0;
        gej_double_var(&dbl, &p_tab[0]);
        for (int i = 1; i < P_TABLE_SIZE; ++i)
            gej_add_var(&p_tab[i], &p_tab[i - 1], &dbl);
    }

    p521_gej acc;
    acc.inf = 1;
    for (int i = top - 1; i >= 0; --i) {
        if (!acc.inf)
            gej_double_var(&acc, &acc);
        if (i < len_s && wnaf_s[i] != 0) {
            int16_t d = wnaf_s[i];
            if (d > 0) {
                gej_add_ge_var(&acc, &acc, &g_table[d >> 1]);
            } else {
                p521_ge ng;
                ge_neg(&ng, &g_table[(-d) >> 1]);
                gej_add_ge_var(&acc, &acc, &ng);
            }
        }
        if (i < len_e && wnaf_e[i] != 0) {
            int16_t d = wnaf_e[i];
            if (d > 0) {
                gej_add_var(&acc, &acc, &p_tab[d >> 1]);
            } else {
                p521_gej np;
                gej_neg(&np, &p_tab[(-d) >> 1]);
                gej_add_var(&acc, &acc, &np);
            }
        }
    }
    if (acc.inf || p521_fe_is_zero(&acc.z))
        return 0;

    p521_fe z2, z3, rx_z2, z3_inv, y_aff;
    fe_sqr_inner(&z2, &acc.z);
    fe_mul_inner(&rx_z2, &rx, &z2);
    if (!p521_fe_equal(&acc.x, &rx_z2))
        return 0;
    fe_mul_inner(&z3, &z2, &acc.z);
    fe_inv_inner(&z3_inv, &z3);
    fe_mul_inner(&y_aff, &acc.y, &z3_inv);
    return !p521_fe_is_odd(&y_aff);
}

int p521_schnorr_verify_compressed(const unsigned char pub[P521_COMPRESSED_BYTES],
                                   const unsigned char rx[P521_FIELD_BYTES],
                                   const unsigned char s[P521_FIELD_BYTES],
                                   const unsigned char e[P521_FIELD_BYTES]) {
    p521_ge pt;
    if (!p521_parse_compressed(&pt, pub))
        return 0;
    return p521_schnorr_core_verify(&pt, rx, s, e);
}
