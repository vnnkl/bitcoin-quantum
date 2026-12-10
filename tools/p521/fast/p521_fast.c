/*
 * Variable-time P-521 (secp521r1) Schnorr-core verifier.
 *
 * Portable 64-bit C core using radix-2^58 field arithmetic mod p = 2^521 - 1,
 * 519-squaring square root with 2-round parallel carry, variable-time 62-step
 * Bernstein-Yang modular inversion, Antipa et al. (2005) half-size scalar
 * decomposition with 63-bit interval Lehmer acceleration, and batched Meloni
 * co-Z affine odd-multiples tables for a 261-bit 4-term Strauss-Shamir MSM.
 *
 * On arm64 (unless P521_FAST_PORTABLE is defined), an optional dual-issue path
 * caches Z^2 and interleaves a scalar 9x58 multiply with dual-lane 18x29 NEON
 * squaring so integer mul/umulh and SIMD vmull/vmlal pipelines run together.
 */
#include "p521_fast.h"

#include <pthread.h>
#include <string.h>

/* The NEON path needs unsigned __int128, so P521_NO_INT128 also selects the portable path. */
#if defined(__aarch64__) && !defined(P521_FAST_PORTABLE) && !defined(P521_NO_INT128)
#include <arm_neon.h>
#define P521_USE_NEON 1
#elif defined(__x86_64__) && defined(P521_FAST_X86) && !defined(P521_FAST_PORTABLE) && !defined(P521_NO_INT128)
#if defined(_WIN32) || defined(__CYGWIN__)
#error "P521_FAST_X86 uses the System V AMD64 ABI"
#endif
#include <cpuid.h>
#include <stdio.h>
#include <stdlib.h>
#define P521_USE_X86 1
#endif

#define P521_M58 0x03ffffffffffffffULL
#define P521_M57 0x01ffffffffffffffULL

#if defined(__SIZEOF_INT128__) && !defined(P521_NO_INT128)
__extension__ typedef unsigned __int128 p521_u128;
__extension__ typedef __int128 p521_i128;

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
#ifndef P521_USE_X86
static inline p521_u128 u128_shr(p521_u128 v, unsigned s) {
    return v >> s;
}
#endif
static inline uint64_t u128_hi(p521_u128 v) {
    return (uint64_t)(v >> 64);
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
static inline uint64_t u128_hi(p521_u128 v) {
    return v.hi;
}
#endif

#ifndef P521_USE_X86
/* Curve parameter b of secp521r1 in radix-2^58. */
static const p521_fe P521_B = {{
    0x3451fd46b503f00ULL, 0x0f7e20f4b0d3c7bULL, 0x00bd3bb1bf07357ULL,
    0x147b1fa4dec594bULL, 0x18ef109e1561939ULL, 0x26cc57cee2d2264ULL,
    0x0540eea2da725b9ULL, 0x2687e4a688682daULL, 0x051953eb9618e1cULL
}};
#endif

/* Base point G of secp521r1 in radix-2^58. */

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

static const p521_ge P521_G2 = {
    {{
        0x2453d609102b570ULL, 0x10397050b0f88f0ULL, 0x31f1c30037d9708ULL,
        0x04876fd6ad9ca52ULL, 0x3c9c8ee6ea2500fULL, 0x02082aec0fb3ad9ULL,
        0x26b820a19c31933ULL, 0x210bdeab567a1f6ULL, 0x06de97823f8c38dULL
    }},
    {{
        0x25bb75ea7b6bb9eULL, 0x00d6355a727b773ULL, 0x2c369cd0c065909ULL,
        0x073e0720ae2a2d7ULL, 0x03ffceb86b2b5acULL, 0x3d3e7dfa3facd93ULL,
        0x212ff4355ed9ecdULL, 0x01c35bcbbf90973ULL, 0x035b23168780155ULL
    }}
};

/* Group order n in little-endian 64-bit limbs, and 2^521 - n (259 bits). */
static const uint64_t P521_N[9] = {
    0xbb6fb71e91386409ULL, 0x3bb5c9b8899c47aeULL, 0x7fcc0148f709a5d0ULL,
    0x51868783bf2f966bULL, 0xfffffffffffffffaULL, 0xffffffffffffffffULL,
    0xffffffffffffffffULL, 0xffffffffffffffffULL, 0x00000000000001ffULL
};
static const uint64_t P521_NC[5] = {
    0x449048e16ec79bf7ULL, 0xc44a36477663b851ULL, 0x8033feb708f65a2fULL,
    0xae79787c40d06994ULL, 0x0000000000000005ULL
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

#ifndef P521_USE_X86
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
#endif

static inline void fe_normalize_inner(p521_fe *r) {
    fe_reduce_full(r);
    if (r->v[0] == P521_M58 && r->v[1] == P521_M58 && r->v[2] == P521_M58 &&
        r->v[3] == P521_M58 && r->v[4] == P521_M58 && r->v[5] == P521_M58 &&
        r->v[6] == P521_M58 && r->v[7] == P521_M58 && r->v[8] == P521_M57) {
        memset(r, 0, sizeof(*r));
    }
}

#ifndef P521_USE_X86
static inline void fe_set_one(p521_fe *r) {
    memset(r, 0, sizeof(*r));
    r->v[0] = 1;
}
#endif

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

#ifndef P521_USE_X86
static inline void fe_scale(p521_fe *r, const p521_fe *a, uint64_t k) {
    for (int i = 0; i < 9; ++i)
        r->v[i] = a->v[i] * k;
}
#endif

#if defined(__GNUC__) || defined(__clang__)
#define P521_INLINE static __attribute__((always_inline)) inline
#else
#define P521_INLINE static inline
#endif

#if defined(__SIZEOF_INT128__) && !defined(P521_NO_INT128)
#define P521_FIELD_INLINE P521_INLINE
#else
#define P521_FIELD_INLINE static inline
#endif

static inline int u64_ctz(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_ctzll(x);
#else
    int n = 0;
    while ((x & 1ULL) == 0) { x >>= 1; ++n; }
    return n;
#endif
}

#ifndef P521_USE_X86
/* Serial carry for general u128 products (t[i] < 2^126). Output v[0..7] <= 2^58, v[8] < 2^57. */
P521_INLINE void fe_carry_u128(p521_fe *r, p521_u128 t0, p521_u128 t1, p521_u128 t2,
                               p521_u128 t3, p521_u128 t4, p521_u128 t5,
                               p521_u128 t6, p521_u128 t7, p521_u128 t8) {
    p521_u128 c = u128_shr(t8, 57);
    uint64_t r8 = u128_lo(t8) & P521_M57;
    uint64_t o0, o1, o2, o3, o4, o5, o6, o7, o8;
    u128_add(&t0, c); o0 = u128_lo(t0) & P521_M58; c = u128_shr(t0, 58);
    u128_add(&t1, c); o1 = u128_lo(t1) & P521_M58; c = u128_shr(t1, 58);
    u128_add(&t2, c); o2 = u128_lo(t2) & P521_M58; c = u128_shr(t2, 58);
    u128_add(&t3, c); o3 = u128_lo(t3) & P521_M58; c = u128_shr(t3, 58);
    u128_add(&t4, c); o4 = u128_lo(t4) & P521_M58; c = u128_shr(t4, 58);
    u128_add(&t5, c); o5 = u128_lo(t5) & P521_M58; c = u128_shr(t5, 58);
    u128_add(&t6, c); o6 = u128_lo(t6) & P521_M58; c = u128_shr(t6, 58);
    u128_add(&t7, c); o7 = u128_lo(t7) & P521_M58; c = u128_shr(t7, 58);
    u128_add(&c, u128_from64(r8));
    o8 = u128_lo(c) & P521_M57;
    o0 += u128_lo(u128_shr(c, 57));
    o1 += o0 >> 58;
    o0 &= P521_M58;
    r->v[0] = o0; r->v[1] = o1; r->v[2] = o2; r->v[3] = o3; r->v[4] = o4;
    r->v[5] = o5; r->v[6] = o6; r->v[7] = o7; r->v[8] = o8;
}

/* Two-round parallel uint64_t carry when t[0..8] < 2^120. Output v[0..7] < 2^58 + 128, v[8] < 2^57 + 64. */
P521_INLINE void fe_carry_par_tight(p521_fe *r, p521_u128 t0, p521_u128 t1, p521_u128 t2,
                                    p521_u128 t3, p521_u128 t4, p521_u128 t5,
                                    p521_u128 t6, p521_u128 t7, p521_u128 t8) {
    uint64_t c0 = (u128_lo(t0) & P521_M58) + u128_lo(u128_shr(t8, 57));
    uint64_t c1 = (u128_lo(t1) & P521_M58) + u128_lo(u128_shr(t0, 58));
    uint64_t c2 = (u128_lo(t2) & P521_M58) + u128_lo(u128_shr(t1, 58));
    uint64_t c3 = (u128_lo(t3) & P521_M58) + u128_lo(u128_shr(t2, 58));
    uint64_t c4 = (u128_lo(t4) & P521_M58) + u128_lo(u128_shr(t3, 58));
    uint64_t c5 = (u128_lo(t5) & P521_M58) + u128_lo(u128_shr(t4, 58));
    uint64_t c6 = (u128_lo(t6) & P521_M58) + u128_lo(u128_shr(t5, 58));
    uint64_t c7 = (u128_lo(t7) & P521_M58) + u128_lo(u128_shr(t6, 58));
    uint64_t c8 = (u128_lo(t8) & P521_M57) + u128_lo(u128_shr(t7, 58));
    r->v[0] = (c0 & P521_M58) + (c8 >> 57);
    r->v[1] = (c1 & P521_M58) + (c0 >> 58);
    r->v[2] = (c2 & P521_M58) + (c1 >> 58);
    r->v[3] = (c3 & P521_M58) + (c2 >> 58);
    r->v[4] = (c4 & P521_M58) + (c3 >> 58);
    r->v[5] = (c5 & P521_M58) + (c4 >> 58);
    r->v[6] = (c6 & P521_M58) + (c5 >> 58);
    r->v[7] = (c7 & P521_M58) + (c6 >> 58);
    r->v[8] = (c8 & P521_M57) + (c7 >> 58);
}

/*
 * Column-scanning multiplication mod p = 2^521 - 1 (9x58-bit limbs).
 * Requires a.v[0..7] <= ma*2^58, a.v[8] <= ma*2^57, b.v[0..7] <= mb*2^58, b.v[8] <= mb*2^57
 * with ma*mb <= 64 and mb <= 8.
 *
 * Overflow proof:
 *   - b[1..8] * 2 <= 16 * 2^58 = 2^62 < 2^64.
 *   - Column 0 sums a0*b0 + 2*(a1*b8 + ... + a8*b1) <= (1 + 2*(0.5 + 6 + 0.5))*ma*mb*2^116
 *     = 15*ma*mb*2^116 <= 960*2^116 < 2^126; carry t >> 58 < 2^68.
 *   - Columns 1..7 each sum at most 14*ma*mb*2^116 + carry < 2^126; carry t >> 58 < 2^68.
 *   - Column 8 sums at most (0.5 + 7 + 0.5)*ma*mb*2^116 + carry <= 512*2^116 + 2^68 < 2^126.
 *   - Wrapping c = (t >> 57) + o0 gives c < 1026*2^58 < 2^69, so c >> 58 <= 1025.
 *   - Propagating into o1 and o2 gives o[0..7] <= 2^58 and o[8] < 2^57 (with o1 < 2^58, o2 <= 2^58).
 * Dual partial accumulators (t, u) per column shorten the serial 128-bit dependency chain while
 * retiring each output limb immediately keeps live register pressure low on 16- and 31-GPR CPUs.
 */
P521_FIELD_INLINE void fe_mul_inner(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    const uint64_t a0 = a->v[0], a1 = a->v[1], a2 = a->v[2], a3 = a->v[3], a4 = a->v[4];
    const uint64_t a5 = a->v[5], a6 = a->v[6], a7 = a->v[7], a8 = a->v[8];
    const uint64_t b0 = b->v[0], b1 = b->v[1], b2 = b->v[2], b3 = b->v[3], b4 = b->v[4];
    const uint64_t b5 = b->v[5], b6 = b->v[6], b7 = b->v[7], b8 = b->v[8];
    const uint64_t b1_2 = b1 * 2, b2_2 = b2 * 2, b3_2 = b3 * 2, b4_2 = b4 * 2;
    const uint64_t b5_2 = b5 * 2, b6_2 = b6 * 2, b7_2 = b7 * 2, b8_2 = b8 * 2;
    p521_u128 t, u;
    uint64_t o0, o1, o2, o3, o4, o5, o6, o7, o8;

    t = u128_mul64(a1, b8_2); u128_add_mul(&t, a2, b7_2); u128_add_mul(&t, a3, b6_2); u128_add_mul(&t, a4, b5_2);
    u = u128_mul64(a5, b4_2); u128_add_mul(&u, a6, b3_2); u128_add_mul(&u, a7, b2_2); u128_add_mul(&u, a8, b1_2);
    u128_add_mul(&u, a0, b0); u128_add(&t, u);
    o0 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b1);   u128_add_mul(&u, a1, b0);   u128_add_mul(&u, a2, b8_2); u128_add_mul(&u, a3, b7_2);
    u128_add_mul(&u, a4, b6_2);
    u128_add_mul(&t, a5, b5_2); u128_add_mul(&t, a6, b4_2); u128_add_mul(&t, a7, b3_2); u128_add_mul(&t, a8, b2_2);
    u128_add(&t, u);
    o1 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b2);   u128_add_mul(&u, a1, b1);   u128_add_mul(&u, a2, b0);   u128_add_mul(&u, a3, b8_2);
    u128_add_mul(&u, a4, b7_2);
    u128_add_mul(&t, a5, b6_2); u128_add_mul(&t, a6, b5_2); u128_add_mul(&t, a7, b4_2); u128_add_mul(&t, a8, b3_2);
    u128_add(&t, u);
    o2 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b3);   u128_add_mul(&u, a1, b2);   u128_add_mul(&u, a2, b1);   u128_add_mul(&u, a3, b0);
    u128_add_mul(&u, a4, b8_2);
    u128_add_mul(&t, a5, b7_2); u128_add_mul(&t, a6, b6_2); u128_add_mul(&t, a7, b5_2); u128_add_mul(&t, a8, b4_2);
    u128_add(&t, u);
    o3 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b4);   u128_add_mul(&u, a1, b3);   u128_add_mul(&u, a2, b2);   u128_add_mul(&u, a3, b1);
    u128_add_mul(&u, a4, b0);
    u128_add_mul(&t, a5, b8_2); u128_add_mul(&t, a6, b7_2); u128_add_mul(&t, a7, b6_2); u128_add_mul(&t, a8, b5_2);
    u128_add(&t, u);
    o4 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b5);   u128_add_mul(&u, a1, b4);   u128_add_mul(&u, a2, b3);   u128_add_mul(&u, a3, b2);
    u128_add_mul(&u, a4, b1);
    u128_add_mul(&t, a5, b0);   u128_add_mul(&t, a6, b8_2); u128_add_mul(&t, a7, b7_2); u128_add_mul(&t, a8, b6_2);
    u128_add(&t, u);
    o5 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b6);   u128_add_mul(&u, a1, b5);   u128_add_mul(&u, a2, b4);   u128_add_mul(&u, a3, b3);
    u128_add_mul(&u, a4, b2);
    u128_add_mul(&t, a5, b1);   u128_add_mul(&t, a6, b0);   u128_add_mul(&t, a7, b8_2); u128_add_mul(&t, a8, b7_2);
    u128_add(&t, u);
    o6 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b7);   u128_add_mul(&u, a1, b6);   u128_add_mul(&u, a2, b5);   u128_add_mul(&u, a3, b4);
    u128_add_mul(&u, a4, b3);
    u128_add_mul(&t, a5, b2);   u128_add_mul(&t, a6, b1);   u128_add_mul(&t, a7, b0);   u128_add_mul(&t, a8, b8_2);
    u128_add(&t, u);
    o7 = u128_lo(t) & P521_M58; t = u128_shr(t, 58);

    u = u128_mul64(a0, b8);   u128_add_mul(&u, a1, b7);   u128_add_mul(&u, a2, b6);   u128_add_mul(&u, a3, b5);
    u128_add_mul(&u, a4, b4);
    u128_add_mul(&t, a5, b3);   u128_add_mul(&t, a6, b2);   u128_add_mul(&t, a7, b1);   u128_add_mul(&t, a8, b0);
    u128_add(&t, u);
    o8 = u128_lo(t) & P521_M57;
    t = u128_shr(t, 57);
    u128_add(&t, u128_from64(o0));
    o0 = u128_lo(t) & P521_M58;
    o1 += u128_lo(u128_shr(t, 58));
    o2 += o1 >> 58;
    o1 &= P521_M58;
    r->v[0] = o0; r->v[1] = o1; r->v[2] = o2; r->v[3] = o3; r->v[4] = o4;
    r->v[5] = o5; r->v[6] = o6; r->v[7] = o7; r->v[8] = o8;
}

#define FE_SQR_ACCUM(a) \
    const uint64_t a0 = (a)->v[0], a1 = (a)->v[1], a2 = (a)->v[2], a3 = (a)->v[3], a4 = (a)->v[4]; \
    const uint64_t a5 = (a)->v[5], a6 = (a)->v[6], a7 = (a)->v[7], a8 = (a)->v[8]; \
    const uint64_t d0 = a0 * 2, d1 = a1 * 2, d2 = a2 * 2, d3 = a3 * 2; \
    const uint64_t d5 = a5 * 2, d6 = a6 * 2, d7 = a7 * 2, d8 = a8 * 2; \
    const uint64_t q5 = a5 * 4, q6 = a6 * 4, q7 = a7 * 4, q8 = a8 * 4; \
    p521_u128 t0 = u128_mul64(a0, a0), p0 = u128_mul64(a2, q7); \
    u128_add_mul(&t0, a1, q8); u128_add_mul(&p0, a3, q6); u128_add(&t0, p0); u128_add_mul(&t0, a4, q5); \
    p521_u128 t1 = u128_mul64(d0, a1), p1 = u128_mul64(a3, q7); \
    u128_add_mul(&t1, a2, q8); u128_add_mul(&p1, a4, q6); u128_add(&t1, p1); u128_add_mul(&t1, d5, a5); \
    p521_u128 t2 = u128_mul64(d0, a2), p2 = u128_mul64(a3, q8); \
    u128_add_mul(&t2, a1, a1); u128_add_mul(&p2, a4, q7); u128_add(&t2, p2); u128_add_mul(&t2, a5, q6); \
    p521_u128 t3 = u128_mul64(d0, a3), p3 = u128_mul64(a4, q8); \
    u128_add_mul(&t3, d1, a2); u128_add_mul(&p3, a5, q7); u128_add(&t3, p3); u128_add_mul(&t3, d6, a6); \
    p521_u128 t4 = u128_mul64(d0, a4), p4 = u128_mul64(a2, a2); \
    u128_add_mul(&t4, d1, a3); u128_add_mul(&p4, a5, q8); u128_add(&t4, p4); u128_add_mul(&t4, a6, q7); \
    p521_u128 t5 = u128_mul64(d0, a5), p5 = u128_mul64(d2, a3); \
    u128_add_mul(&t5, d1, a4); u128_add_mul(&p5, a6, q8); u128_add(&t5, p5); u128_add_mul(&t5, d7, a7); \
    p521_u128 t6 = u128_mul64(d0, a6), p6 = u128_mul64(d2, a4); \
    u128_add_mul(&t6, d1, a5); u128_add_mul(&p6, a3, a3); u128_add(&t6, p6); u128_add_mul(&t6, a7, q8); \
    p521_u128 t7 = u128_mul64(d0, a7), p7 = u128_mul64(d2, a5); \
    u128_add_mul(&t7, d1, a6); u128_add_mul(&p7, d3, a4); u128_add(&t7, p7); u128_add_mul(&t7, d8, a8); \
    p521_u128 t8 = u128_mul64(d0, a8), p8 = u128_mul64(d2, a6); \
    u128_add_mul(&t8, d1, a7); u128_add_mul(&p8, d3, a5); u128_add(&t8, p8); u128_add_mul(&t8, a4, a4)

/* Requires a.v[0..7] <= 8*2^58, a.v[8] <= 8*2^57. Output has v[0..7] <= 2^58, v[8] < 2^57. */
P521_FIELD_INLINE void fe_sqr_inner(p521_fe *r, const p521_fe *a) {
    FE_SQR_ACCUM(a);
    fe_carry_u128(r, t0, t1, t2, t3, t4, t5, t6, t7, t8);
}

/* Requires a.v[0..7] < 2^58 + 2048, a.v[8] < 2^57 + 2048. */
P521_INLINE void fe_sqr_tight(p521_fe *r, const p521_fe *a) {
    FE_SQR_ACCUM(a);
    fe_carry_par_tight(r, t0, t1, t2, t3, t4, t5, t6, t7, t8);
}

static void fe_sqrn(p521_fe *r, const p521_fe *a, int n) {
    p521_fe t = *a;
    for (int i = 0; i < n; ++i)
        fe_sqr_tight(&t, &t);
    *r = t;
}
#endif

#ifdef P521_USE_X86
/*
 * Saturated 9x64-bit internal field arithmetic backed by BMI2+ADX assembly kernels
 * in p521_fast_x86.S.
 *
 * Limb bounds:
 *   - Standard / reduced elements satisfy 0 <= x <= p = 2^521 - 1, i.e., v[0..7] arbitrary
 *     uint64_t and v[8] <= 0x1ff. All Jacobian point coordinates (X, Y, Z), affine table
 *     entries, and outputs of p521_x86_mul / p521_x86_sqr / p521_x86_sqrn / fe64_reduce_weak
 *     maintain this invariant.
 *   - Unreduced intermediate sums/differences/shifts passed to p521_x86_mul or p521_x86_sqr
 *     satisfy v[8] <= 0xfff (< 16*p), well within the assembly kernel precondition v[8] <= 0xffff.
 *     Specifically, the largest intermediate passed into mul/sqr is r + d <= 7*p (v[8] <= 0xdff)
 *     in gej64_dbl_add_ge_xy_var; the largest value passed to fe64_is_zero_small is d <= 5*p
 *     (precondition <= 16*p); every third operand b of fe64_sub(r, a, b) is standard (v[8] <= 0x1ff).
 *   - The public p521_fe ABI stays radix-2^58; conversions occur only at public entry/exit
 *     and around the single Bernstein-Yang inversion.
 */
typedef struct {
    uint64_t v[9];
} fe64;

typedef struct {
    fe64 x;
    fe64 y;
} ge64;

typedef struct {
    fe64 x, y, z;
    int inf;
} gej64;

__attribute__((visibility("hidden")))
extern void p521_x86_mul(uint64_t r[9], const uint64_t x[9], const uint64_t y[9]);
__attribute__((visibility("hidden")))
extern void p521_x86_sqr(uint64_t r[9], const uint64_t x[9]);
__attribute__((visibility("hidden")))
extern void p521_x86_sqrn(uint64_t r[9], const uint64_t x[9], int n);

__attribute__((noinline, target("no-bmi2,no-adx")))
static int p521_x86_cpuid_missing(void) {
    unsigned int max_leaf = __get_cpuid_max(0, NULL);
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (max_leaf >= 7)
        __cpuid_count(7, 0, eax, ebx, ecx, edx);
    return ((ebx & (1u << 8)) ? 0 : 1) | ((ebx & (1u << 19)) ? 0 : 2);
}

static int g_x86_cpu_ok = 0;

__attribute__((noinline))
static void p521_x86_check_cpu_slow(void) {
    int missing = p521_x86_cpuid_missing();
    if (missing != 0) {
        fprintf(stderr, "p521-fast-x86: CPU lacks required instruction sets:%s%s\n",
                (missing & 1) ? " BMI2" : "", (missing & 2) ? " ADX" : "");
        exit(1);
    }
    __atomic_store_n(&g_x86_cpu_ok, 1, __ATOMIC_RELEASE);
}

static inline void p521_x86_require_cpu(void) {
    if (__builtin_expect(!__atomic_load_n(&g_x86_cpu_ok, __ATOMIC_ACQUIRE), 0))
        p521_x86_check_cpu_slow();
}

static inline void fe64_from_fe(fe64 *r, const p521_fe *a) {
    r->v[0] = a->v[0] | (a->v[1] << 58);
    r->v[1] = (a->v[1] >> 6) | (a->v[2] << 52);
    r->v[2] = (a->v[2] >> 12) | (a->v[3] << 46);
    r->v[3] = (a->v[3] >> 18) | (a->v[4] << 40);
    r->v[4] = (a->v[4] >> 24) | (a->v[5] << 34);
    r->v[5] = (a->v[5] >> 30) | (a->v[6] << 28);
    r->v[6] = (a->v[6] >> 36) | (a->v[7] << 22);
    r->v[7] = (a->v[7] >> 42) | (a->v[8] << 16);
    r->v[8] = a->v[8] >> 48;
}

static inline void fe_from_fe64(p521_fe *r, const fe64 *a) {
    r->v[0] = a->v[0] & P521_M58;
    r->v[1] = ((a->v[0] >> 58) | (a->v[1] << 6)) & P521_M58;
    r->v[2] = ((a->v[1] >> 52) | (a->v[2] << 12)) & P521_M58;
    r->v[3] = ((a->v[2] >> 46) | (a->v[3] << 18)) & P521_M58;
    r->v[4] = ((a->v[3] >> 40) | (a->v[4] << 24)) & P521_M58;
    r->v[5] = ((a->v[4] >> 34) | (a->v[5] << 30)) & P521_M58;
    r->v[6] = ((a->v[5] >> 28) | (a->v[6] << 36)) & P521_M58;
    r->v[7] = ((a->v[6] >> 22) | (a->v[7] << 42)) & P521_M58;
    r->v[8] = (a->v[7] >> 16) | (a->v[8] << 48);
}

static inline void fe64_set_one(fe64 *r) {
    memset(r, 0, sizeof(*r));
    r->v[0] = 1;
}

/* Fold v[8] >> 9 into v[0]. Requires v[8] < 2^60; output satisfies v[8] <= 0x1ff (0 <= r <= p). */
P521_INLINE void fe64_reduce_weak(fe64 *r) {
    uint64_t c = r->v[8] >> 9;
    r->v[8] &= 0x1ffULL;
    uint64_t v0 = r->v[0] + c;
    r->v[0] = v0;
    if (__builtin_expect(v0 < c, 0)) {
        for (int i = 1; i < 8; ++i) {
            if (++r->v[i] != 0)
                return;
        }
        uint64_t v8 = r->v[8] + 1;
        r->v[8] = v8 & 0x1ffULL;
        r->v[0] += v8 >> 9; /* v0 < 2^51 after wrap, so +1 cannot carry again. */
    }
}

static inline void fe64_normalize(fe64 *r) {
    fe64_reduce_weak(r);
    if ((r->v[0] & r->v[1] & r->v[2] & r->v[3] &
         r->v[4] & r->v[5] & r->v[6] & r->v[7]) == UINT64_MAX &&
        r->v[8] == 0x1ffULL) {
        memset(r, 0, sizeof(*r));
    }
}

static inline int fe64_is_zero_std(const fe64 *a) {
    if ((a->v[0] | a->v[1] | a->v[2] | a->v[3] |
         a->v[4] | a->v[5] | a->v[6] | a->v[7] | a->v[8]) == 0)
        return 1;
    return (a->v[0] & a->v[1] & a->v[2] & a->v[3] &
            a->v[4] & a->v[5] & a->v[6] & a->v[7]) == UINT64_MAX &&
           a->v[8] == 0x1ffULL;
}

/* Fast zero check modulo p when 0 <= a <= 16*p (multiples of p have v[0] in [2^64-16, 2^64-1] U {0}). */
static inline int fe64_is_zero_small(const fe64 *a) {
    if (__builtin_expect(a->v[0] + 16ULL <= 16ULL, 0)) {
        fe64 t = *a;
        fe64_reduce_weak(&t);
        return fe64_is_zero_std(&t);
    }
    return 0;
}

/* Unrolled straight-line 9-limb carry chain (avoids GCC -O2 stack-copy/canary overhead). */
P521_INLINE void fe64_add(fe64 *r, const fe64 *a, const fe64 *b) {
    uint64_t t;
    __asm__ (
        "movq 0(%[a]), %[t]\n\taddq 0(%[b]), %[t]\n\tmovq %[t], 0(%[r])\n\t"
        "movq 8(%[a]), %[t]\n\tadcq 8(%[b]), %[t]\n\tmovq %[t], 8(%[r])\n\t"
        "movq 16(%[a]), %[t]\n\tadcq 16(%[b]), %[t]\n\tmovq %[t], 16(%[r])\n\t"
        "movq 24(%[a]), %[t]\n\tadcq 24(%[b]), %[t]\n\tmovq %[t], 24(%[r])\n\t"
        "movq 32(%[a]), %[t]\n\tadcq 32(%[b]), %[t]\n\tmovq %[t], 32(%[r])\n\t"
        "movq 40(%[a]), %[t]\n\tadcq 40(%[b]), %[t]\n\tmovq %[t], 40(%[r])\n\t"
        "movq 48(%[a]), %[t]\n\tadcq 48(%[b]), %[t]\n\tmovq %[t], 48(%[r])\n\t"
        "movq 56(%[a]), %[t]\n\tadcq 56(%[b]), %[t]\n\tmovq %[t], 56(%[r])\n\t"
        "movq 64(%[a]), %[t]\n\tadcq 64(%[b]), %[t]\n\tmovq %[t], 64(%[r])"
        : [t] "=&r"(t), "=m"(*r)
        : [r] "r"(r), [a] "r"(a), [b] "r"(b), "m"(*a), "m"(*b)
        : "cc");
}

/* Exact p - a for standard a (v[8] <= 0x1ff); output is strictly standard. */
P521_INLINE void fe64_neg(fe64 *r, const fe64 *a) {
    r->v[0] = ~a->v[0];
    r->v[1] = ~a->v[1];
    r->v[2] = ~a->v[2];
    r->v[3] = ~a->v[3];
    r->v[4] = ~a->v[4];
    r->v[5] = ~a->v[5];
    r->v[6] = ~a->v[6];
    r->v[7] = ~a->v[7];
    r->v[8] = a->v[8] ^ 0x1ffULL;
}

/*
 * Exact a + p - b for standard b (v[8] <= 0x1ff). Because x86-64 notq leaves CF unchanged,
 * the carry chain stays intact through word 8; adding 0x200 converts ~b[8] to (0x1ff - b[8])
 * modulo 2^64 (valid whenever a[8] + 0x200 < 2^64).
 */
P521_INLINE void fe64_sub(fe64 *r, const fe64 *a, const fe64 *b) {
    uint64_t t;
    __asm__ (
        "movq 0(%[b]), %[t]\n\tnotq %[t]\n\taddq 0(%[a]), %[t]\n\tmovq %[t], 0(%[r])\n\t"
        "movq 8(%[b]), %[t]\n\tnotq %[t]\n\tadcq 8(%[a]), %[t]\n\tmovq %[t], 8(%[r])\n\t"
        "movq 16(%[b]), %[t]\n\tnotq %[t]\n\tadcq 16(%[a]), %[t]\n\tmovq %[t], 16(%[r])\n\t"
        "movq 24(%[b]), %[t]\n\tnotq %[t]\n\tadcq 24(%[a]), %[t]\n\tmovq %[t], 24(%[r])\n\t"
        "movq 32(%[b]), %[t]\n\tnotq %[t]\n\tadcq 32(%[a]), %[t]\n\tmovq %[t], 32(%[r])\n\t"
        "movq 40(%[b]), %[t]\n\tnotq %[t]\n\tadcq 40(%[a]), %[t]\n\tmovq %[t], 40(%[r])\n\t"
        "movq 48(%[b]), %[t]\n\tnotq %[t]\n\tadcq 48(%[a]), %[t]\n\tmovq %[t], 48(%[r])\n\t"
        "movq 56(%[b]), %[t]\n\tnotq %[t]\n\tadcq 56(%[a]), %[t]\n\tmovq %[t], 56(%[r])\n\t"
        "movq 64(%[b]), %[t]\n\tnotq %[t]\n\tadcq 64(%[a]), %[t]\n\taddq $0x200, %[t]\n\tmovq %[t], 64(%[r])"
        : [t] "=&r"(t), "=m"(*r)
        : [r] "r"(r), [a] "r"(a), [b] "r"(b), "m"(*a), "m"(*b)
        : "cc");
}

static inline void fe64_sub_pair(fe64 *r, const fe64 *a, const fe64 *b, const fe64 *c) {
    fe64 t;
    fe64_sub(&t, a, b);
    fe64_sub(r, &t, c);
}

P521_INLINE void fe64_shl(fe64 *r, const fe64 *a, unsigned k) {
    uint64_t v0 = a->v[0], v1 = a->v[1], v2 = a->v[2], v3 = a->v[3];
    uint64_t v4 = a->v[4], v5 = a->v[5], v6 = a->v[6], v7 = a->v[7], v8 = a->v[8];
    unsigned rk = 64 - k;
    r->v[8] = (v8 << k) | (v7 >> rk);
    r->v[7] = (v7 << k) | (v6 >> rk);
    r->v[6] = (v6 << k) | (v5 >> rk);
    r->v[5] = (v5 << k) | (v4 >> rk);
    r->v[4] = (v4 << k) | (v3 >> rk);
    r->v[3] = (v3 << k) | (v2 >> rk);
    r->v[2] = (v2 << k) | (v1 >> rk);
    r->v[1] = (v1 << k) | (v0 >> rk);
    r->v[0] = v0 << k;
}

/* Exact 2^k * (p - a) for standard a (v[8] <= 0x1ff) and 1 <= k <= 3; fuses neg + shl in registers. */
P521_INLINE void fe64_neg_shl(fe64 *r, const fe64 *a, unsigned k) {
    uint64_t v0 = ~a->v[0], v1 = ~a->v[1], v2 = ~a->v[2], v3 = ~a->v[3];
    uint64_t v4 = ~a->v[4], v5 = ~a->v[5], v6 = ~a->v[6], v7 = ~a->v[7];
    uint64_t v8 = a->v[8] ^ 0x1ffULL;
    unsigned rk = 64 - k;
    r->v[8] = (v8 << k) | (v7 >> rk);
    r->v[7] = (v7 << k) | (v6 >> rk);
    r->v[6] = (v6 << k) | (v5 >> rk);
    r->v[5] = (v5 << k) | (v4 >> rk);
    r->v[4] = (v4 << k) | (v3 >> rk);
    r->v[3] = (v3 << k) | (v2 >> rk);
    r->v[2] = (v2 << k) | (v1 >> rk);
    r->v[1] = (v1 << k) | (v0 >> rk);
    r->v[0] = v0 << k;
}

static inline void fe64_mul3(fe64 *r, const fe64 *a) {
    fe64 t;
    fe64_shl(&t, a, 1);
    fe64_add(r, &t, a);
}

static inline int fe64_from_bytes(fe64 *r, const unsigned char in[P521_FIELD_BYTES]) {
    if (in[0] > 1)
        return 0;
    r->v[0] = load_be64(in + 58);
    r->v[1] = load_be64(in + 50);
    r->v[2] = load_be64(in + 42);
    r->v[3] = load_be64(in + 34);
    r->v[4] = load_be64(in + 26);
    r->v[5] = load_be64(in + 18);
    r->v[6] = load_be64(in + 10);
    r->v[7] = load_be64(in + 2);
    r->v[8] = ((uint64_t)in[0] << 8) | (uint64_t)in[1];
    if ((r->v[0] & r->v[1] & r->v[2] & r->v[3] &
         r->v[4] & r->v[5] & r->v[6] & r->v[7]) == UINT64_MAX &&
        r->v[8] == 0x1ffULL)
        return 0;
    return 1;
}

static int fe64_sqrt_inner(fe64 *r, const fe64 *a) {
    fe64 cand, chk, diff;
    p521_x86_sqrn(cand.v, a->v, 519);
    p521_x86_sqr(chk.v, cand.v);
    fe64_sub(&diff, &chk, a);
    fe64_reduce_weak(&diff);
    if (!fe64_is_zero_std(&diff))
        return 0;
    fe64_normalize(&cand);
    *r = cand;
    return 1;
}

static const fe64 P521_B64 = {{
    0xef451fd46b503f00ULL, 0x3573df883d2c34f1ULL, 0x1652c0bd3bb1bf07ULL,
    0x56193951ec7e937bULL, 0xb8b489918ef109e1ULL, 0xa2da725b99b315f3ULL,
    0x929a21a0b68540eeULL, 0x953eb9618e1c9a1fULL, 0x0000000000000051ULL
}};
#endif

#ifdef P521_USE_NEON
/*
 * Interleaved scalar 9x58 multiply (mr = ma * mb) and dual-lane 18x29 NEON
 * squaring (r0 = s0^2, r1 = s1^2) mod 2^521 - 1. Interleaving keeps both
 * independent computations inside the out-of-order issue window so scalar
 * mul/umulh and NEON vmull/vmlal pipelines execute concurrently (~27 ns total
 * vs ~40 ns sequentially on Apple M5 Max).
 *
 * Preconditions: ma, mb satisfy fe_mul_inner bounds; s0, s1 satisfy
 * v[0..7] < 2^58 + 2^28 and v[8] < 2^57 + 2^28; mr, r0, r1 do not alias inputs.
 */
static __attribute__((noinline)) void fe_mul_and_sqr_x2_neon(
    p521_fe *restrict mr, const p521_fe *restrict ma, const p521_fe *restrict mb,
    p521_fe *restrict r0, p521_fe *restrict r1,
    const p521_fe *restrict s0, const p521_fe *restrict s1) {
    const uint64x2_t m29 = vdupq_n_u64(0x1fffffffULL);
    const uint64x2_t m28 = vdupq_n_u64(0x0fffffffULL);
    uint32x4_t p0, p1, p2, p3, p4, p5, p6, p7, p8;
#define N_LOAD(pk, i) do { \
    uint64x2_t _v = {s0->v[i], s1->v[i]}; \
    pk = vcombine_u32(vmovn_u64(vandq_u64(_v, m29)), vshrn_n_u64(_v, 29)); \
} while (0)
    N_LOAD(p0, 0); N_LOAD(p1, 1); N_LOAD(p2, 2); N_LOAD(p3, 3); N_LOAD(p4, 4);
    N_LOAD(p5, 5); N_LOAD(p6, 6); N_LOAD(p7, 7); N_LOAD(p8, 8);
#undef N_LOAD
    uint64_t a0 = ma->v[0];
    const uint64_t a1 = ma->v[1], a2 = ma->v[2], a3 = ma->v[3], a4 = ma->v[4];
    const uint64_t a5 = ma->v[5], a6 = ma->v[6], a7 = ma->v[7], a8 = ma->v[8];
    const uint64_t b0 = mb->v[0], b1 = mb->v[1], b2 = mb->v[2], b3 = mb->v[3], b4 = mb->v[4];
    const uint64_t b5 = mb->v[5], b6 = mb->v[6], b7 = mb->v[7], b8 = mb->v[8];
    const uint64_t b1_2 = b1 * 2, b2_2 = b2 * 2, b3_2 = b3 * 2, b4_2 = b4 * 2;
    const uint64_t b5_2 = b5 * 2, b6_2 = b6 * 2, b7_2 = b7 * 2, b8_2 = b8 * 2;
#define n0L vget_low_u32(p0)
#define n0H vget_high_u32(p0)
#define n1L vget_low_u32(p1)
#define n1H vget_high_u32(p1)
#define n2L vget_low_u32(p2)
#define n2H vget_high_u32(p2)
#define n3L vget_low_u32(p3)
#define n3H vget_high_u32(p3)
#define n4L vget_low_u32(p4)
#define n4H vget_high_u32(p4)
#define n5L vget_low_u32(p5)
#define n5H vget_high_u32(p5)
#define n6L vget_low_u32(p6)
#define n6H vget_high_u32(p6)
#define n7L vget_low_u32(p7)
#define n7H vget_high_u32(p7)
#define n8L vget_low_u32(p8)
#define n8H vget_high_u32(p8)
#define NM(x, y) vmull_u32((x), (y))
#define NA(s, x, y) vmlal_u32((s), (x), (y))
#define S2(a, b, c, d) NA(NM(a, b), c, d)
#define S3(a, b, c, d, e, f) NA(S2(a, b, c, d), e, f)
#define S4(a, b, c, d, e, f, g, h) vaddq_u64(S2(a, b, c, d), S2(e, f, g, h))
#define S5(a,b,c,d,e,f,g,h,i,j) vaddq_u64(S3(a,b,c,d,e,f), S2(g,h,i,j))
#define S6(a,b,c,d,e,f,g,h,i,j,k,l) vaddq_u64(S3(a,b,c,d,e,f), S3(g,h,i,j,k,l))
#define S7(a,b,c,d,e,f,g,h,i,j,k,l,m,n) vaddq_u64(S4(a,b,c,d,e,f,g,h), S3(i,j,k,l,m,n))
#define S8(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p) vaddq_u64(S4(a,b,c,d,e,f,g,h), S4(i,j,k,l,m,n,o,p))
#define S9(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r) vaddq_u64(S5(a,b,c,d,e,f,g,h,i,j), S4(k,l,m,n,o,p,q,r))
#define BARRIER(vec, u128var) do { \
    uint64_t _lo = (uint64_t)(u128var); \
    __asm__ volatile("" : "+w"(p0), "+r"(a0) : "w"(vec), "r"(_lo)); \
} while (0)
/* Independent 2-limb (58-bit) NEON pair with outgoing carry; eliminates the 18-step carry chain. */
#define N_PAIR(idx, e_expr, o_expr, omask, oshift) do { \
    uint64x2_t _e = (e_expr); \
    uint64x2_t _o = vaddq_u64((o_expr), vshrq_n_u64(_e, 29)); \
    w##idx = vaddq_u64(vandq_u64(_e, m29), vshlq_n_u64(vandq_u64(_o, (omask)), 29)); \
    c##idx = vshrq_n_u64(_o, (oshift)); \
} while (0)
    uint64x2_t w0, w1, w2, w3, w4, w5, w6, w7, w8;
    uint64x2_t c0, c1, c2, c3, c4, c5, c6, c7, c8;
    p521_u128 t0, t1, t2, t3, t4, t5, t6, t7, t8;

    N_PAIR(0,
        vaddq_u64(NM(n0L,n0L), vaddq_u64(vshlq_n_u64(S8(n0H,n8H,n1L,n8L,n1H,n7H,n2L,n7L,n2H,n6H,n3L,n6L,n3H,n5H,n4L,n5L), 2), vshlq_n_u64(NM(n4H,n4H), 1))),
        vaddq_u64(vshlq_n_u64(NM(n0L,n0H), 1), vshlq_n_u64(S8(n1L,n8H,n1H,n8L,n2L,n7H,n2H,n7L,n3L,n6H,n3H,n6L,n4L,n5H,n4H,n5L), 2)),
        m29, 29);
    t0 = (p521_u128)a0*b0 + (p521_u128)a1*b8_2 + (p521_u128)a2*b7_2 + (p521_u128)a3*b6_2 +
         (p521_u128)a4*b5_2 + (p521_u128)a5*b4_2 + (p521_u128)a6*b3_2 + (p521_u128)a7*b2_2 + (p521_u128)a8*b1_2;
    BARRIER(c0, t0);

    N_PAIR(1,
        vaddq_u64(vaddq_u64(NM(n0H,n0H), vshlq_n_u64(NM(n0L,n1L), 1)), vaddq_u64(vshlq_n_u64(S7(n1H,n8H,n2L,n8L,n2H,n7H,n3L,n7L,n3H,n6H,n4L,n6L,n4H,n5H), 2), vshlq_n_u64(NM(n5L,n5L), 1))),
        vaddq_u64(vshlq_n_u64(S2(n0L,n1H,n0H,n1L), 1), vshlq_n_u64(S7(n2L,n8H,n2H,n8L,n3L,n7H,n3H,n7L,n4L,n6H,n4H,n6L,n5L,n5H), 2)),
        m29, 29);
    t1 = (p521_u128)a0*b1 + (p521_u128)a1*b0 + (p521_u128)a2*b8_2 + (p521_u128)a3*b7_2 +
         (p521_u128)a4*b6_2 + (p521_u128)a5*b5_2 + (p521_u128)a6*b4_2 + (p521_u128)a7*b3_2 + (p521_u128)a8*b2_2;
    BARRIER(c1, t1);

    N_PAIR(2,
        vaddq_u64(vaddq_u64(NM(n1L,n1L), vshlq_n_u64(S2(n0L,n2L,n0H,n1H), 1)), vaddq_u64(vshlq_n_u64(S6(n2H,n8H,n3L,n8L,n3H,n7H,n4L,n7L,n4H,n6H,n5L,n6L), 2), vshlq_n_u64(NM(n5H,n5H), 1))),
        vaddq_u64(vshlq_n_u64(S3(n0L,n2H,n0H,n2L,n1L,n1H), 1), vshlq_n_u64(S6(n3L,n8H,n3H,n8L,n4L,n7H,n4H,n7L,n5L,n6H,n5H,n6L), 2)),
        m29, 29);
    t2 = (p521_u128)a0*b2 + (p521_u128)a1*b1 + (p521_u128)a2*b0 + (p521_u128)a3*b8_2 +
         (p521_u128)a4*b7_2 + (p521_u128)a5*b6_2 + (p521_u128)a6*b5_2 + (p521_u128)a7*b4_2 + (p521_u128)a8*b3_2;
    BARRIER(c2, t2);

    N_PAIR(3,
        vaddq_u64(vaddq_u64(NM(n1H,n1H), vshlq_n_u64(S3(n0L,n3L,n0H,n2H,n1L,n2L), 1)), vaddq_u64(vshlq_n_u64(S5(n3H,n8H,n4L,n8L,n4H,n7H,n5L,n7L,n5H,n6H), 2), vshlq_n_u64(NM(n6L,n6L), 1))),
        vaddq_u64(vshlq_n_u64(S4(n0L,n3H,n0H,n3L,n1L,n2H,n1H,n2L), 1), vshlq_n_u64(S5(n4L,n8H,n4H,n8L,n5L,n7H,n5H,n7L,n6L,n6H), 2)),
        m29, 29);
    t3 = (p521_u128)a0*b3 + (p521_u128)a1*b2 + (p521_u128)a2*b1 + (p521_u128)a3*b0 +
         (p521_u128)a4*b8_2 + (p521_u128)a5*b7_2 + (p521_u128)a6*b6_2 + (p521_u128)a7*b5_2 + (p521_u128)a8*b4_2;
    BARRIER(c3, t3);

    N_PAIR(4,
        vaddq_u64(vaddq_u64(NM(n2L,n2L), vshlq_n_u64(S4(n0L,n4L,n0H,n3H,n1L,n3L,n1H,n2H), 1)), vaddq_u64(vshlq_n_u64(S4(n4H,n8H,n5L,n8L,n5H,n7H,n6L,n7L), 2), vshlq_n_u64(NM(n6H,n6H), 1))),
        vaddq_u64(vshlq_n_u64(S5(n0L,n4H,n0H,n4L,n1L,n3H,n1H,n3L,n2L,n2H), 1), vshlq_n_u64(S4(n5L,n8H,n5H,n8L,n6L,n7H,n6H,n7L), 2)),
        m29, 29);
    t4 = (p521_u128)a0*b4 + (p521_u128)a1*b3 + (p521_u128)a2*b2 + (p521_u128)a3*b1 +
         (p521_u128)a4*b0 + (p521_u128)a5*b8_2 + (p521_u128)a6*b7_2 + (p521_u128)a7*b6_2 + (p521_u128)a8*b5_2;
    BARRIER(c4, t4);

    N_PAIR(5,
        vaddq_u64(vaddq_u64(NM(n2H,n2H), vshlq_n_u64(S5(n0L,n5L,n0H,n4H,n1L,n4L,n1H,n3H,n2L,n3L), 1)), vaddq_u64(vshlq_n_u64(S3(n5H,n8H,n6L,n8L,n6H,n7H), 2), vshlq_n_u64(NM(n7L,n7L), 1))),
        vaddq_u64(vshlq_n_u64(S6(n0L,n5H,n0H,n5L,n1L,n4H,n1H,n4L,n2L,n3H,n2H,n3L), 1), vshlq_n_u64(S3(n6L,n8H,n6H,n8L,n7L,n7H), 2)),
        m29, 29);
    t5 = (p521_u128)a0*b5 + (p521_u128)a1*b4 + (p521_u128)a2*b3 + (p521_u128)a3*b2 +
         (p521_u128)a4*b1 + (p521_u128)a5*b0 + (p521_u128)a6*b8_2 + (p521_u128)a7*b7_2 + (p521_u128)a8*b6_2;
    BARRIER(c5, t5);

    N_PAIR(6,
        vaddq_u64(vaddq_u64(NM(n3L,n3L), vshlq_n_u64(S6(n0L,n6L,n0H,n5H,n1L,n5L,n1H,n4H,n2L,n4L,n2H,n3H), 1)), vaddq_u64(vshlq_n_u64(S2(n6H,n8H,n7L,n8L), 2), vshlq_n_u64(NM(n7H,n7H), 1))),
        vaddq_u64(vshlq_n_u64(S7(n0L,n6H,n0H,n6L,n1L,n5H,n1H,n5L,n2L,n4H,n2H,n4L,n3L,n3H), 1), vshlq_n_u64(S2(n7L,n8H,n7H,n8L), 2)),
        m29, 29);
    t6 = (p521_u128)a0*b6 + (p521_u128)a1*b5 + (p521_u128)a2*b4 + (p521_u128)a3*b3 +
         (p521_u128)a4*b2 + (p521_u128)a5*b1 + (p521_u128)a6*b0 + (p521_u128)a7*b8_2 + (p521_u128)a8*b7_2;
    BARRIER(c6, t6);

    N_PAIR(7,
        vaddq_u64(vaddq_u64(NM(n3H,n3H), vshlq_n_u64(S7(n0L,n7L,n0H,n6H,n1L,n6L,n1H,n5H,n2L,n5L,n2H,n4H,n3L,n4L), 1)), vaddq_u64(vshlq_n_u64(NM(n7H,n8H), 2), vshlq_n_u64(NM(n8L,n8L), 1))),
        vaddq_u64(vshlq_n_u64(S8(n0L,n7H,n0H,n7L,n1L,n6H,n1H,n6L,n2L,n5H,n2H,n5L,n3L,n4H,n3H,n4L), 1), vshlq_n_u64(NM(n8L,n8H), 2)),
        m29, 29);
    t7 = (p521_u128)a0*b7 + (p521_u128)a1*b6 + (p521_u128)a2*b5 + (p521_u128)a3*b4 +
         (p521_u128)a4*b3 + (p521_u128)a5*b2 + (p521_u128)a6*b1 + (p521_u128)a7*b0 + (p521_u128)a8*b8_2;
    BARRIER(c7, t7);

    N_PAIR(8,
        vaddq_u64(vaddq_u64(NM(n4L,n4L), vshlq_n_u64(S8(n0L,n8L,n0H,n7H,n1L,n7L,n1H,n6H,n2L,n6L,n2H,n5H,n3L,n5L,n3H,n4H), 1)), vshlq_n_u64(NM(n8H,n8H), 1)),
        vshlq_n_u64(S9(n0L,n8H,n0H,n8L,n1L,n7H,n1H,n7L,n2L,n6H,n2H,n6L,n3L,n5H,n3H,n5L,n4L,n4H), 1),
        m28, 28);
    t8 = (p521_u128)a0*b8 + (p521_u128)a1*b7 + (p521_u128)a2*b6 + (p521_u128)a3*b5 +
         (p521_u128)a4*b4 + (p521_u128)a5*b3 + (p521_u128)a6*b2 + (p521_u128)a7*b1 + (p521_u128)a8*b0;

    /* Single parallel carry addition across the 9 pairs (each w < 2^58, c < 2^35). */
    w0 = vaddq_u64(w0, c8); w1 = vaddq_u64(w1, c0); w2 = vaddq_u64(w2, c1);
    w3 = vaddq_u64(w3, c2); w4 = vaddq_u64(w4, c3); w5 = vaddq_u64(w5, c4);
    w6 = vaddq_u64(w6, c5); w7 = vaddq_u64(w7, c6); w8 = vaddq_u64(w8, c7);
    {
        const uint64x2_t m58 = vdupq_n_u64(P521_M58);
        const uint64x2_t m57 = vdupq_n_u64(P521_M57);
        c0 = vshrq_n_u64(w0, 58); c1 = vshrq_n_u64(w1, 58); c2 = vshrq_n_u64(w2, 58);
        c3 = vshrq_n_u64(w3, 58); c4 = vshrq_n_u64(w4, 58); c5 = vshrq_n_u64(w5, 58);
        c6 = vshrq_n_u64(w6, 58); c7 = vshrq_n_u64(w7, 58); c8 = vshrq_n_u64(w8, 57);
        w0 = vaddq_u64(vandq_u64(w0, m58), c8); w1 = vaddq_u64(vandq_u64(w1, m58), c0);
        w2 = vaddq_u64(vandq_u64(w2, m58), c1); w3 = vaddq_u64(vandq_u64(w3, m58), c2);
        w4 = vaddq_u64(vandq_u64(w4, m58), c3); w5 = vaddq_u64(vandq_u64(w5, m58), c4);
        w6 = vaddq_u64(vandq_u64(w6, m58), c5); w7 = vaddq_u64(vandq_u64(w7, m58), c6);
        w8 = vaddq_u64(vandq_u64(w8, m57), c7);
        r0->v[0] = vgetq_lane_u64(w0, 0); r1->v[0] = vgetq_lane_u64(w0, 1);
        r0->v[1] = vgetq_lane_u64(w1, 0); r1->v[1] = vgetq_lane_u64(w1, 1);
        r0->v[2] = vgetq_lane_u64(w2, 0); r1->v[2] = vgetq_lane_u64(w2, 1);
        r0->v[3] = vgetq_lane_u64(w3, 0); r1->v[3] = vgetq_lane_u64(w3, 1);
        r0->v[4] = vgetq_lane_u64(w4, 0); r1->v[4] = vgetq_lane_u64(w4, 1);
        r0->v[5] = vgetq_lane_u64(w5, 0); r1->v[5] = vgetq_lane_u64(w5, 1);
        r0->v[6] = vgetq_lane_u64(w6, 0); r1->v[6] = vgetq_lane_u64(w6, 1);
        r0->v[7] = vgetq_lane_u64(w7, 0); r1->v[7] = vgetq_lane_u64(w7, 1);
        r0->v[8] = vgetq_lane_u64(w8, 0); r1->v[8] = vgetq_lane_u64(w8, 1);
    }
    fe_carry_u128(mr, t0, t1, t2, t3, t4, t5, t6, t7, t8);
#undef S2
#undef S3
#undef S4
#undef S5
#undef S6
#undef S7
#undef S8
#undef S9
#undef n0L
#undef n0H
#undef n1L
#undef n1H
#undef n2L
#undef n2H
#undef n3L
#undef n3H
#undef n4L
#undef n4H
#undef n5L
#undef n5H
#undef n6L
#undef n6H
#undef n7L
#undef n7H
#undef n8L
#undef n8H
#undef NM
#undef BARRIER
#undef NA
#undef N_PAIR
}
#endif

#ifndef P521_USE_X86
/* Fast zero check assuming a.v[0..7] < 16*2^58 and a.v[8] < 16*2^57. */
static inline int fe_is_zero_small(const p521_fe *a) {
    if (((a->v[0] + 16ULL) & P521_M58) > 32ULL)
        return 0;
    return p521_fe_is_zero(a);
}
#endif

#if defined(__SIZEOF_INT128__) && !defined(P521_NO_INT128)
/*
 * Variable-time Bernstein-Yang modular inversion mod p = 2^521 - 1 using
 * 62-step transitions on signed radix-2^62 (f, g) and radix-2^58 (d, e).
 * Because 2^521 == 1 (mod p), dividing out 2^total at the end is a single
 * cyclic bit rotation of length (521 - total % 521) % 521.
 */
typedef struct {
    int64_t u, v, q, r;
} by_trans;

static inline int64_t by_divsteps62_var(int64_t eta, uint64_t f0, uint64_t g0, by_trans *t) {
    uint64_t u = 1, v = 0, q = 0, r = 1;
    int i = 62;
    for (;;) {
        int zeros = u64_ctz(g0 | (UINT64_MAX << i));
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

static inline p521_i128 i128_shr(p521_i128 x, unsigned s) {
    return x < 0 ? ~((~x) >> s) : (x >> s);
}

static void by_update_fg(int64_t f[9], int64_t g[9], const by_trans *t, int len) {
    const int64_t M62 = (int64_t)((1ULL << 62) - 1ULL);
    const p521_i128 u = t->u, v = t->v, q = t->q, r = t->r;
    p521_i128 cf = u * f[0] + v * g[0];
    p521_i128 cg = q * f[0] + r * g[0];
    cf = i128_shr(cf, 62);
    cg = i128_shr(cg, 62);
    for (int i = 1; i < len; ++i) {
        cf += u * f[i] + v * g[i];
        cg += q * f[i] + r * g[i];
        f[i - 1] = (int64_t)cf & M62;
        g[i - 1] = (int64_t)cg & M62;
        cf = i128_shr(cf, 62);
        cg = i128_shr(cg, 62);
    }
    f[len - 1] = (int64_t)cf;
    g[len - 1] = (int64_t)cg;
}

static void by_update_de(int64_t d[9], int64_t e[9], const by_trans *t) {
    const int64_t M58 = (int64_t)P521_M58;
    const int64_t M57 = (int64_t)P521_M57;
    const p521_i128 u = t->u, v = t->v, q = t->q, r = t->r;
    p521_i128 td[9], te[9];
    for (int i = 0; i < 9; ++i) {
        td[i] = u * d[i] + v * e[i];
        te[i] = q * d[i] + r * e[i];
    }
    p521_i128 cd = i128_shr(td[8], 57);
    p521_i128 ce = i128_shr(te[8], 57);
    int64_t d8 = (int64_t)td[8] & M57;
    int64_t e8 = (int64_t)te[8] & M57;
    for (int i = 0; i < 8; ++i) {
        cd += td[i];
        ce += te[i];
        d[i] = (int64_t)cd & M58;
        e[i] = (int64_t)ce & M58;
        cd = i128_shr(cd, 58);
        ce = i128_shr(ce, 58);
    }
    cd += d8;
    ce += e8;
    d[8] = (int64_t)cd & M57;
    e[8] = (int64_t)ce & M57;
    d[0] += (int64_t)i128_shr(cd, 57);
    e[0] += (int64_t)i128_shr(ce, 57);
}

static void fe_inv_inner(p521_fe *out, const p521_fe *a) {
    const uint64_t M62 = (1ULL << 62) - 1ULL;
    p521_fe x = *a;
    fe_normalize_inner(&x);
    if ((x.v[0] | x.v[1] | x.v[2] | x.v[3] | x.v[4] |
         x.v[5] | x.v[6] | x.v[7] | x.v[8]) == 0) {
        memset(out, 0, sizeof(*out));
        return;
    }

    /* Convert normalized 9x58 x to signed 9x62 g; set f = p = 2^521 - 1. */
    int64_t f[9] = {
        (int64_t)M62, (int64_t)M62, (int64_t)M62, (int64_t)M62,
        (int64_t)M62, (int64_t)M62, (int64_t)M62, (int64_t)M62,
        (int64_t)((1ULL << 25) - 1ULL)
    };
    int64_t g[9];
    g[0] = (int64_t)((x.v[0] | (x.v[1] << 58)) & M62);
    g[1] = (int64_t)(((x.v[1] >> 4) | (x.v[2] << 54)) & M62);
    g[2] = (int64_t)(((x.v[2] >> 8) | (x.v[3] << 50)) & M62);
    g[3] = (int64_t)(((x.v[3] >> 12) | (x.v[4] << 46)) & M62);
    g[4] = (int64_t)(((x.v[4] >> 16) | (x.v[5] << 42)) & M62);
    g[5] = (int64_t)(((x.v[5] >> 20) | (x.v[6] << 38)) & M62);
    g[6] = (int64_t)(((x.v[6] >> 24) | (x.v[7] << 34)) & M62);
    g[7] = (int64_t)(((x.v[7] >> 28) | (x.v[8] << 30)) & M62);
    g[8] = (int64_t)(x.v[8] >> 32);

    int64_t d[9] = {0}, e[9] = {1, 0, 0, 0, 0, 0, 0, 0, 0};
    int64_t eta = -1;
    int len = 9;
    int total = 0;

    for (;;) {
        by_trans t;
        eta = by_divsteps62_var(eta, (uint64_t)f[0], (uint64_t)g[0], &t);
        by_update_de(d, e, &t);
        by_update_fg(f, g, &t, len);
        total += 62;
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
        for (int i = 0; i < 9; ++i)
            d[i] = -d[i];
    }
    /* Lift signed d (|d[0]| < 2^59, d[1..7] in (-2^58, 2^58), d[8] in (-2^57, 2^57)) using +4*p. */
    p521_fe pos;
    for (int i = 0; i < 8; ++i)
        pos.v[i] = (uint64_t)(d[i] + (int64_t)(4ULL * P521_M58));
    pos.v[8] = (uint64_t)(d[8] + (int64_t)(4ULL * P521_M57));
    fe_normalize_inner(&pos);

    /* Multiply by 2^(-total) mod (2^521 - 1) via cyclic left rotate by rot = (521 - total % 521) % 521. */
    int rot = (521 - (total % 521)) % 521;
    if (rot == 0) {
        *out = pos;
        return;
    }
    uint64_t w[9];
    w[0] = pos.v[0] | (pos.v[1] << 58);
    w[1] = (pos.v[1] >> 6) | (pos.v[2] << 52);
    w[2] = (pos.v[2] >> 12) | (pos.v[3] << 46);
    w[3] = (pos.v[3] >> 18) | (pos.v[4] << 40);
    w[4] = (pos.v[4] >> 24) | (pos.v[5] << 34);
    w[5] = (pos.v[5] >> 30) | (pos.v[6] << 28);
    w[6] = (pos.v[6] >> 36) | (pos.v[7] << 22);
    w[7] = (pos.v[7] >> 42) | (pos.v[8] << 16);
    w[8] = pos.v[8] >> 48; /* 9 bits */

    /* Extract bit-rotated 58-bit limbs directly from the 521-bit ring. */
    int rshift = 521 - rot;
    for (int i = 0; i < 9; ++i) {
        int start = rshift + i * 58;
        if (start >= 521)
            start -= 521;
        int width = (i == 8) ? 57 : 58;
        uint64_t mask = (i == 8) ? P521_M57 : P521_M58;
        int wi = start >> 6;
        int bi = start & 63;
        int avail = (wi == 8) ? (9 - bi) : (64 - bi);
        uint64_t val = w[wi] >> bi;
        if (avail < width) {
            int wi2 = (wi == 8) ? 0 : (wi + 1);
            val |= w[wi2] << avail;
            int avail2 = avail + (wi2 == 8 ? 9 : 64);
            if (avail2 < width) {
                int wi3 = (wi2 == 8) ? 0 : (wi2 + 1);
                val |= w[wi3] << avail2;
            }
        }
        out->v[i] = val & mask;
    }
}
#else
/* Fermat inversion mod p = 2^521 - 1 fallback when __int128 is unavailable. */
static void fe_inv_inner(p521_fe *r, const p521_fe *a) {
    p521_fe x2, x3, x4, x8, x16, x32, x64, x128, x256, x512, t;
    fe_sqr_inner(&t, a);
    fe_mul_inner(&x2, &t, a);
    fe_sqr_inner(&t, &x2);
    fe_mul_inner(&x3, &t, a);
    fe_sqr_inner(&t, &x3);
    fe_mul_inner(&x4, &t, a);
    fe_sqrn(&t, &x4, 4);
    fe_mul_inner(&x8, &t, &x4);
    fe_sqrn(&t, &x8, 8);
    fe_mul_inner(&x16, &t, &x8);
    fe_sqrn(&t, &x16, 16);
    fe_mul_inner(&x32, &t, &x16);
    fe_sqrn(&t, &x32, 32);
    fe_mul_inner(&x64, &t, &x32);
    fe_sqrn(&t, &x64, 64);
    fe_mul_inner(&x128, &t, &x64);
    fe_sqrn(&t, &x128, 128);
    fe_mul_inner(&x256, &t, &x128);
    fe_sqrn(&t, &x256, 256);
    fe_mul_inner(&x512, &t, &x256);
    fe_sqrn(&t, &x512, 4);
    fe_mul_inner(&t, &t, &x4);
    fe_sqrn(&t, &t, 3);
    fe_mul_inner(&t, &t, &x3);
    fe_sqrn(&t, &t, 2);
    fe_mul_inner(r, &t, a);
}
#endif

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

#ifdef P521_USE_X86
__attribute__((noinline)) static void fe_mul_x86_pub(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_fe ta = *a, tb = *b;
    fe64 xa, xb, xr;
    fe_reduce_full(&ta);
    fe_reduce_full(&tb);
    fe64_from_fe(&xa, &ta);
    fe64_from_fe(&xb, &tb);
    p521_x86_mul(xr.v, xa.v, xb.v);
    fe_from_fe64(r, &xr);
}

__attribute__((noinline)) static void fe_sqr_x86_pub(p521_fe *r, const p521_fe *a) {
    p521_fe ta = *a;
    fe64 xa, xr;
    fe_reduce_full(&ta);
    fe64_from_fe(&xa, &ta);
    p521_x86_sqr(xr.v, xa.v);
    fe_from_fe64(r, &xr);
}

void p521_fe_mul(p521_fe *r, const p521_fe *a, const p521_fe *b) {
    p521_x86_require_cpu();
    fe_mul_x86_pub(r, a, b);
}

void p521_fe_sqr(p521_fe *r, const p521_fe *a) {
    p521_x86_require_cpu();
    fe_sqr_x86_pub(r, a);
}
#else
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
#endif

void p521_fe_inv(p521_fe *r, const p521_fe *a) {
    p521_fe ta = *a;
    fe_reduce_full(&ta);
    fe_inv_inner(r, &ta);
    fe_normalize_inner(r);
}

/* For p = 2^521 - 1, (p + 1) / 4 = 2^519, so sqrt(a) = a^(2^519) when a is a residue. */
#ifdef P521_USE_X86
__attribute__((noinline)) static int fe_sqrt_x86_pub(p521_fe *r, const p521_fe *a) {
    p521_fe ta = *a;
    fe64 xa, xr;
    fe_reduce_full(&ta);
    fe64_from_fe(&xa, &ta);
    if (!fe64_sqrt_inner(&xr, &xa))
        return 0;
    fe_from_fe64(r, &xr);
    return 1;
}

int p521_fe_sqrt(p521_fe *r, const p521_fe *a) {
    p521_x86_require_cpu();
    return fe_sqrt_x86_pub(r, a);
}
#else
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
#endif

#if defined(P521_COUNT_FALLBACKS) && !defined(P521_USE_NEON)
static uint64_t g_dbl_add_h0_hits = 0;
static uint64_t g_dbl_add_d0_hits = 0;
static uint64_t g_dbl_add_r0_hits = 0;
#endif
#ifdef P521_COUNT_FALLBACKS
/* Additions of two points with equal y and different x (r == 0 with h != 0). Test builds only. */
static uint64_t g_add_r0_hits = 0;
#define P521_COUNT_R0(counter, is_zero_expr)                          \
    do {                                                              \
        if (is_zero_expr)                                             \
            __atomic_fetch_add(&(counter), 1, __ATOMIC_RELAXED);      \
    } while (0)
#else
#define P521_COUNT_R0(counter, is_zero_expr) ((void)0)
#endif

#ifndef P521_USE_X86
/* Jacobian point (X/Z^2, Y/Z^3). Invariant: coordinates satisfy v[0..7] < 2^58 + 64, v[8] < 2^57 + 64. */
typedef struct {
    p521_fe x, y, z;
    int inf;
} p521_gej;

/* Fast single-pass parallel carry when v[i] < 2^63: output v[0..7] < 2^58 + 64, v[8] < 2^57 + 64. */
P521_INLINE void fe_reduce_par64(p521_fe *r) {
    uint64_t v0 = r->v[0], v1 = r->v[1], v2 = r->v[2], v3 = r->v[3], v4 = r->v[4];
    uint64_t v5 = r->v[5], v6 = r->v[6], v7 = r->v[7], v8 = r->v[8];
    r->v[0] = (v0 & P521_M58) + (v8 >> 57);
    r->v[1] = (v1 & P521_M58) + (v0 >> 58);
    r->v[2] = (v2 & P521_M58) + (v1 >> 58);
    r->v[3] = (v3 & P521_M58) + (v2 >> 58);
    r->v[4] = (v4 & P521_M58) + (v3 >> 58);
    r->v[5] = (v5 & P521_M58) + (v4 >> 58);
    r->v[6] = (v6 & P521_M58) + (v5 >> 58);
    r->v[7] = (v7 & P521_M58) + (v6 >> 58);
    r->v[8] = (v8 & P521_M57) + (v7 >> 58);
}

static inline void ge_neg(p521_ge *r, const p521_ge *a) {
    r->x = a->x;
    fe_neg_bias(&r->y, &a->y, 2);
    fe_reduce_par64(&r->y);
}

#ifndef P521_USE_NEON
/*
 * dbl-2001-b for a = -3 (3M + 5S), deferring the factor of 3 on alpha until after
 * alpha0^2 and alpha0*(4*beta - x3) so every squaring satisfies fe_sqr_tight bounds.
 * Valid secp521r1 points never have y == 0 (prime odd order n).
 */
static void gej_double_var(p521_gej *r, const p521_gej *a) {
    if (a->inf) {
        r->inf = 1;
        return;
    }
    p521_fe delta, gamma, beta, alpha0, t1, t2, gamma2, x3, y3, z3;
    fe_sqr_tight(&delta, &a->z);
    fe_sqr_tight(&gamma, &a->y);
    fe_mul_inner(&beta, &a->x, &gamma);
    fe_sub_bias(&t1, &a->x, &delta, 2);
    fe_add_raw(&t2, &a->x, &delta);
    fe_mul_inner(&alpha0, &t1, &t2);
    fe_sqr_tight(&t1, &alpha0);
    fe_scale(&t1, &t1, 9);
    fe_scale(&t2, &beta, 8);
    fe_sub_bias(&x3, &t1, &t2, 9);
    fe_reduce_par64(&x3);

    fe_scale(&t1, &beta, 4);
    fe_sub_bias(&t2, &t1, &x3, 2);
    fe_mul_inner(&t1, &alpha0, &t2);
    fe_scale(&t1, &t1, 3);
    fe_sqr_tight(&gamma2, &gamma);
    fe_scale(&t2, &gamma2, 8);
    fe_sub_bias(&y3, &t1, &t2, 9);
    fe_reduce_par64(&y3);

    fe_add_raw(&t1, &a->y, &a->z);
    fe_reduce_par64(&t1);
    fe_sqr_tight(&t2, &t1);
    fe_add_raw(&t1, &gamma, &delta);
    fe_sub_bias(&z3, &t2, &t1, 3);
    fe_reduce_par64(&z3);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

/*
 * Mixed Jacobian-affine addition (madd-2007-bl with deferred x4/x8 scaling, 7M + 4S).
 * Accepts bx with v[0..7] < 2^58 + 64, v[8] < 2^57 + 64, and by with v[0..7] <= 2*P521_M58,
 * v[8] <= 2*P521_M57 (so callers may pass fe_neg_bias(y, 2) without copying x). Safe when r == a.
 */
static void gej_add_ge_xy_var(p521_gej *r, const p521_gej *a, const p521_fe *bx, const p521_fe *by) {
    if (a->inf) {
        r->x = *bx;
        r->y = *by;
        fe_reduce_par64(&r->y);
        fe_set_one(&r->z);
        r->inf = 0;
        return;
    }
    p521_fe z1z1, u2, s2, h, rr, hh, hhh, vv, t1, t2, x3q, x3, y3e, y3, z3;
    fe_sqr_tight(&z1z1, &a->z);
    fe_mul_inner(&u2, bx, &z1z1);
    fe_mul_inner(&t1, &a->z, &z1z1);
    fe_mul_inner(&s2, by, &t1);
    fe_sub_bias(&h, &u2, &a->x, 2);
    fe_sub_bias(&rr, &s2, &a->y, 2);
    if (fe_is_zero_small(&h)) {
        if (fe_is_zero_small(&rr))
            gej_double_var(r, a);
        else
            r->inf = 1;
        return;
    }
    P521_COUNT_R0(g_add_r0_hits, fe_is_zero_small(&rr));
    fe_reduce_par64(&h);
    fe_reduce_par64(&rr);
    fe_sqr_tight(&hh, &h);
    fe_mul_inner(&hhh, &h, &hh);
    fe_mul_inner(&vv, &a->x, &hh);

    fe_sqr_tight(&t1, &rr);
    fe_scale(&t2, &vv, 2);
    fe_add_raw(&t2, &t2, &hhh);
    fe_sub_bias(&x3q, &t1, &t2, 4);
    fe_reduce_par64(&x3q);
    fe_scale(&x3, &x3q, 4);
    fe_reduce_par64(&x3);

    fe_sub_bias(&t1, &vv, &x3q, 2);
    fe_mul_inner(&t2, &rr, &t1);
    fe_mul_inner(&t1, &a->y, &hhh);
    fe_sub_bias(&y3e, &t2, &t1, 2);
    fe_scale(&y3, &y3e, 8);
    fe_reduce_par64(&y3);

    fe_add_raw(&t1, &a->z, &h);
    fe_reduce_par64(&t1);
    fe_sqr_tight(&t2, &t1);
    fe_add_raw(&t1, &z1z1, &hh);
    fe_sub_bias(&z3, &t2, &t1, 3);
    fe_reduce_par64(&z3);

    r->x = x3;
    r->y = y3;
    r->z = z3;
    r->inf = 0;
}

/*
 * Fused mixed double-and-add a = 2*a + (bx, by) computed via co-Z (a + b) + a (11M + 7S vs
 * 10M + 9S for separate doubling and mixed addition). Requires !a->inf; same bx/by bounds as
 * gej_add_ge_xy_var. Falls back to separate double + add on exceptional h == 0 or d == 0.
 */
static void gej_dbl_add_ge_xy_var(p521_gej *a, const p521_fe *bx, const p521_fe *by) {
    p521_fe z1z1, u2, s2, h, r, hh, hhh, v, w, r2, d, d2, d3, v2, rd2, l, l2, hd2, t1, t2, x3, y3, z3;
    fe_sqr_tight(&z1z1, &a->z);
    fe_mul_inner(&u2, bx, &z1z1);
    fe_mul_inner(&t1, &a->z, &z1z1);
    fe_mul_inner(&s2, by, &t1);
    fe_sub_bias(&h, &u2, &a->x, 2);
    fe_sub_bias(&r, &s2, &a->y, 2);
    if (fe_is_zero_small(&h)) {
#ifdef P521_COUNT_FALLBACKS
        __atomic_fetch_add(&g_dbl_add_h0_hits, 1, __ATOMIC_RELAXED);
#endif
        gej_double_var(a, a);
        gej_add_ge_xy_var(a, a, bx, by);
        return;
    }
    P521_COUNT_R0(g_dbl_add_r0_hits, fe_is_zero_small(&r));
    fe_reduce_par64(&h);
    fe_reduce_par64(&r);
    fe_sqr_tight(&hh, &h);
    fe_mul_inner(&hhh, &h, &hh);
    fe_mul_inner(&v, &a->x, &hh);
    fe_mul_inner(&w, &a->y, &hhh);
    fe_sqr_tight(&r2, &r);
    fe_scale(&t1, &v, 3);
    fe_add_raw(&t1, &t1, &hhh);
    fe_sub_bias(&d, &t1, &r2, 2);
    if (fe_is_zero_small(&d)) {
#ifdef P521_COUNT_FALLBACKS
        __atomic_fetch_add(&g_dbl_add_d0_hits, 1, __ATOMIC_RELAXED);
#endif
        gej_double_var(a, a);
        gej_add_ge_xy_var(a, a, bx, by);
        return;
    }
    fe_reduce_par64(&d);
    fe_sqr_tight(&d2, &d);
    fe_mul_inner(&d3, &d, &d2);
    fe_mul_inner(&v2, &v, &d2);
    fe_add_raw(&t1, &r, &d);
    fe_reduce_par64(&t1);
    fe_sqr_tight(&rd2, &t1);
    fe_add_raw(&t2, &r2, &d2);
    fe_sub_bias(&rd2, &rd2, &t2, 3);
    fe_scale(&t1, &w, 4);
    fe_sub_bias(&l, &t1, &rd2, 5);
    fe_reduce_par64(&l);
    fe_sqr_tight(&l2, &l);
    fe_scale(&t1, &d3, 4);
    fe_add_raw(&t1, &l2, &t1);
    fe_scale(&t2, &v2, 8);
    fe_sub_bias(&x3, &t1, &t2, 9);
    fe_reduce_par64(&x3);
    fe_scale(&t1, &v2, 4);
    fe_sub_bias(&t2, &t1, &x3, 2);
    fe_mul_inner(&t1, &l, &t2);
    fe_mul_inner(&t2, &w, &d3);
    fe_scale(&t2, &t2, 8);
    fe_sub_bias(&y3, &t1, &t2, 9);
    fe_reduce_par64(&y3);
    fe_add_raw(&t1, &h, &d);
    fe_reduce_par64(&t1);
    fe_sqr_tight(&hd2, &t1);
    fe_add_raw(&t2, &hh, &d2);
    fe_sub_bias(&hd2, &hd2, &t2, 3);
    fe_mul_inner(&z3, &a->z, &hd2);

    a->x = x3;
    a->y = y3;
    a->z = z3;
}

#else
/*
 * Cached-Z^2 Jacobian doubling (dbl-2001-b, 3M + 5S): offloads 4 of 5 squarings
 * (gamma, (Y+Z)^2, gamma^2, and next Z^2) onto NEON concurrently with alpha0 and beta.
 */
static void gej_double_z2_neon(p521_gej *a, p521_fe *z2_io) {
    if (a->inf)
        return;
    p521_fe delta = *z2_io;
    p521_fe t1, t2, yz, alpha0, alpha, gamma, yz2, beta, gamma2, x3, y3, z3;
    fe_sub_bias(&t1, &a->x, &delta, 2);
    fe_add_raw(&t2, &a->x, &delta);
    fe_add_raw(&yz, &a->y, &a->z);
    fe_reduce_par64(&yz);
    fe_mul_and_sqr_x2_neon(&alpha0, &t1, &t2, &gamma, &yz2, &a->y, &yz);

    fe_add_raw(&t1, &gamma, &delta);
    fe_sub_bias(&z3, &yz2, &t1, 3);
    fe_reduce_par64(&z3);
    fe_mul_and_sqr_x2_neon(&beta, &a->x, &gamma, &gamma2, z2_io, &gamma, &z3);

    fe_scale(&alpha, &alpha0, 3);
    fe_sqr_inner(&t1, &alpha);
    fe_scale(&t2, &beta, 8);
    fe_sub_bias(&x3, &t1, &t2, 9);
    fe_reduce_par64(&x3);

    fe_scale(&t1, &beta, 4);
    fe_sub_bias(&t2, &t1, &x3, 2);
    fe_mul_inner(&t1, &alpha, &t2);
    fe_scale(&t2, &gamma2, 8);
    fe_sub_bias(&y3, &t1, &t2, 9);
    fe_reduce_par64(&y3);

    a->x = x3;
    a->y = y3;
    a->z = z3;
}

/* Cached-Z^2 mixed Jacobian-affine addition (madd-2007-bl, 7M + 4S). */
static void gej_add_ge_z2_neon(p521_gej *a, p521_fe *z2_io, const p521_ge *b) {
    if (a->inf) {
        a->x = b->x;
        a->y = b->y;
        fe_set_one(&a->z);
        fe_set_one(z2_io);
        a->inf = 0;
        return;
    }
    p521_fe z1z1 = *z2_io;
    p521_fe u2, s2, h, rr, rr_r, zh, hh, iv, jv, vv, rr2, zh2, t1, t2, x3, y3, z3, dummy;
    fe_mul_inner(&u2, &b->x, &z1z1);
    fe_mul_inner(&t1, &a->z, &z1z1);
    fe_mul_inner(&s2, &b->y, &t1);
    fe_sub_bias(&h, &u2, &a->x, 2);
    fe_sub_bias(&rr, &s2, &a->y, 2);
    if (fe_is_zero_small(&h)) {
        if (fe_is_zero_small(&rr))
            gej_double_z2_neon(a, z2_io);
        else
            a->inf = 1;
        return;
    }
    P521_COUNT_R0(g_add_r0_hits, fe_is_zero_small(&rr));
    fe_scale(&rr, &rr, 2);
    rr_r = rr;
    fe_reduce_par64(&rr_r);
    fe_add_raw(&zh, &a->z, &h);
    fe_reduce_par64(&zh);
    fe_sqr_inner(&hh, &h);
    fe_scale(&iv, &hh, 4);
    fe_mul_and_sqr_x2_neon(&jv, &h, &iv, &rr2, &zh2, &rr_r, &zh);
    fe_add_raw(&t1, &z1z1, &hh);
    fe_sub_bias(&z3, &zh2, &t1, 3);
    fe_reduce_par64(&z3);

    fe_mul_inner(&vv, &a->x, &iv);
    fe_scale(&t2, &vv, 2);
    fe_add_raw(&t2, &t2, &jv);
    fe_sub_bias(&x3, &rr2, &t2, 4);
    fe_reduce_par64(&x3);

    fe_mul_and_sqr_x2_neon(&t1, &a->y, &jv, z2_io, &dummy, &z3, &z3);
    fe_sub_bias(&t2, &vv, &x3, 2);
    fe_mul_inner(&y3, &rr, &t2);
    fe_scale(&t1, &t1, 2);
    fe_sub_bias(&y3, &y3, &t1, 3);
    fe_reduce_par64(&y3);

    a->x = x3;
    a->y = y3;
    a->z = z3;
}

static inline void gej_add_signed_ge_z2_neon(p521_gej *acc, p521_fe *z2_io,
                                             const p521_ge *tab, int16_t d) {
    if (d > 0) {
        gej_add_ge_z2_neon(acc, z2_io, &tab[d >> 1]);
    } else {
        p521_ge neg;
        ge_neg(&neg, &tab[(-d) >> 1]);
        gej_add_ge_z2_neon(acc, z2_io, &neg);
    }
}
#endif

/* Precomputed odd multiples of G and G2 = 2^261 * G. */
#ifndef W_G
#define W_G 12
#endif
#define G_TABLE_SIZE (1 << (W_G - 2))
#ifndef W_P
#define W_P 5
#endif
#define P_TABLE_SIZE (1 << (W_P - 2))

static p521_ge g_table[G_TABLE_SIZE];
static p521_ge g2_table[G_TABLE_SIZE];
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

/*
 * Forward co-Z odd-multiples build (Meloni DBLU 2M + 4S for (2*base, base') plus ZADD
 * 5M + 2S and 1M Z-product per entry). Reusing 4*beta and 8*gamma^2 from doubling base
 * lifts base to Z = 2*base->y without the extra 3M + 1S rescaling.
 * Populates pts[1..count-1] representing [3*base, 5*base, ..., (2*count-1)*base]
 * with relative Z factors in zr[1..count-1], and writes the cumulative Z of pts[count-1].
 */
static void coz_table_forward(p521_fe *z_out, p521_ge *pts, p521_fe *zr,
                              size_t count, const p521_ge *base) {
    p521_fe one, gamma, beta, alpha0, gamma2, t1, t2, rx, ry, dx, dy, z_acc;
    fe_set_one(&one);
    fe_sqr_tight(&gamma, &base->y);
    fe_mul_inner(&beta, &base->x, &gamma);
    fe_sub_bias(&t1, &base->x, &one, 1);
    fe_add_raw(&t2, &base->x, &one);
    fe_mul_inner(&alpha0, &t1, &t2);
    fe_sqr_tight(&t1, &alpha0);
    fe_scale(&t1, &t1, 9);
    fe_scale(&t2, &beta, 8);
    fe_sub_bias(&dx, &t1, &t2, 9);
    fe_reduce_par64(&dx);
    fe_scale(&rx, &beta, 4);
    fe_reduce_par64(&rx);
    fe_sub_bias(&t2, &rx, &dx, 2);
    fe_mul_inner(&t1, &alpha0, &t2);
    fe_scale(&t1, &t1, 3);
    fe_sqr_tight(&gamma2, &gamma);
    fe_scale(&ry, &gamma2, 8);
    fe_reduce_par64(&ry);
    fe_sub_bias(&dy, &t1, &ry, 2);
    fe_reduce_par64(&dy);
    fe_scale(&z_acc, &base->y, 2);
    fe_reduce_par64(&z_acc);
    for (size_t i = 1; i < count; ++i) {
        p521_fe h, c, w1, w2, dyd, dd, dw, a1, t, x3, y3;
        fe_sub_bias(&h, &rx, &dx, 2);
        fe_reduce_par64(&h);
        zr[i] = h;
#ifdef P521_USE_NEON
        p521_fe z_prev = z_acc, dyd_r;
        fe_sub_bias(&dyd, &ry, &dy, 2);
        dyd_r = dyd;
        fe_reduce_par64(&dyd_r);
        fe_mul_and_sqr_x2_neon(&z_acc, &z_prev, &h, &c, &dd, &h, &dyd_r);
        fe_mul_inner(&w1, &rx, &c);
        fe_mul_inner(&w2, &dx, &c);
#else
        fe_mul_inner(&z_acc, &z_acc, &h);
        fe_sqr_tight(&c, &h);
        fe_mul_inner(&w1, &rx, &c);
        fe_mul_inner(&w2, &dx, &c);
        fe_sub_bias(&dyd, &ry, &dy, 2);
        fe_reduce_par64(&dyd);
        fe_sqr_tight(&dd, &dyd);
#endif
        fe_sub_bias(&dw, &w1, &w2, 2);
        fe_mul_inner(&a1, &ry, &dw);
        fe_add_raw(&t, &w1, &w2);
        fe_sub_bias(&x3, &dd, &t, 3);
        fe_reduce_par64(&x3);
        fe_sub_bias(&t, &w1, &x3, 2);
        fe_mul_inner(&y3, &dyd, &t);
        fe_sub_bias(&y3, &y3, &a1, 2);
        fe_reduce_par64(&y3);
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

static void coz_table_unwind(p521_ge *out, const p521_ge *base,
                             const p521_ge *pts, const p521_fe *zr,
                             size_t count, const p521_fe *inv_top) {
    p521_fe inv = *inv_top;
    for (size_t i = count - 1; i >= 1; --i) {
        p521_fe zi2, zi3;
        fe_sqr_tight(&zi2, &inv);
        fe_mul_inner(&zi3, &zi2, &inv);
        fe_mul_inner(&out[i].x, &pts[i].x, &zi2);
        fe_mul_inner(&out[i].y, &pts[i].y, &zi3);
        if (i > 1)
            fe_mul_inner(&inv, &inv, &zr[i]);
    }
    out[0] = *base;
}

static void init_tables(void) {
    static p521_ge pts[G_TABLE_SIZE];
    static p521_fe zr[G_TABLE_SIZE];
    p521_fe z, inv;
    coz_table_forward(&z, pts, zr, G_TABLE_SIZE, &P521_G);
    fe_inv_inner(&inv, &z);
    coz_table_unwind(g_table, &P521_G, pts, zr, G_TABLE_SIZE, &inv);
    coz_table_forward(&z, pts, zr, G_TABLE_SIZE, &P521_G2);
    fe_inv_inner(&inv, &z);
    coz_table_unwind(g2_table, &P521_G2, pts, zr, G_TABLE_SIZE, &inv);
}

void p521_fast_init(void) {
    pthread_once(&g_once, init_tables);
}
#else /* P521_USE_X86 */

#ifndef W_G
#define W_G 12
#endif
#define G_TABLE_SIZE (1 << (W_G - 2))
#ifndef W_P
#define W_P 5
#endif
#define P_TABLE_SIZE (1 << (W_P - 2))

static ge64 g_table64[G_TABLE_SIZE];
static ge64 g2_table64[G_TABLE_SIZE];
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static inline void fe64_inv(fe64 *r, const fe64 *a) {
    p521_fe t;
    fe_from_fe64(&t, a);
    fe_inv_inner(&t, &t);
    fe64_from_fe(r, &t);
}

/* dbl-2001-b (3M + 5S) in saturated 9x64 limbs. All outputs satisfy v[8] <= 0x1ff. */
static void gej64_double_var(gej64 *a) {
    if (a->inf)
        return;
    fe64 delta, gamma, beta, alpha, t1, t2, gamma2, x3, y3, z3;
    p521_x86_sqr(delta.v, a->z.v);
    p521_x86_sqr(gamma.v, a->y.v);
    p521_x86_mul(beta.v, a->x.v, gamma.v);
    fe64_sub(&t1, &a->x, &delta);
    fe64_add(&t2, &a->x, &delta);
    p521_x86_mul(alpha.v, t1.v, t2.v);
    fe64_mul3(&alpha, &alpha);
    p521_x86_sqr(t1.v, alpha.v);
    fe64_neg_shl(&t2, &beta, 3);
    fe64_add(&x3, &t1, &t2);
    fe64_reduce_weak(&x3);

    fe64_shl(&t1, &beta, 2);
    fe64_sub(&t2, &t1, &x3);
    p521_x86_mul(t1.v, alpha.v, t2.v);
    p521_x86_sqr(gamma2.v, gamma.v);
    fe64_neg_shl(&t2, &gamma2, 3);
    fe64_add(&y3, &t1, &t2);
    fe64_reduce_weak(&y3);

    fe64_add(&t1, &a->y, &a->z);
    p521_x86_sqr(t2.v, t1.v);
    fe64_sub_pair(&z3, &t2, &gamma, &delta);
    fe64_reduce_weak(&z3);

    a->x = x3;
    a->y = y3;
    a->z = z3;
}

/* madd-2007-bl (7M + 4S) in saturated 9x64 limbs. Inputs bx, by satisfy v[8] <= 0x1ff. */
static void gej64_add_ge_xy_var(gej64 *a, const fe64 *bx, const fe64 *by) {
    if (a->inf) {
        a->x = *bx;
        a->y = *by;
        fe64_set_one(&a->z);
        a->inf = 0;
        return;
    }
    fe64 z1z1, u2, s2, h, rr, hh, iv, jv, vv, t1, t2, x3, y3, z3;
    p521_x86_sqr(z1z1.v, a->z.v);
    p521_x86_mul(u2.v, bx->v, z1z1.v);
    p521_x86_mul(t1.v, a->z.v, z1z1.v);
    p521_x86_mul(s2.v, by->v, t1.v);
    fe64_sub(&h, &u2, &a->x);
    fe64_sub(&rr, &s2, &a->y);
    if (fe64_is_zero_small(&h)) {
        if (fe64_is_zero_small(&rr))
            gej64_double_var(a);
        else
            a->inf = 1;
        return;
    }
    P521_COUNT_R0(g_add_r0_hits, fe64_is_zero_small(&rr));
    fe64_shl(&rr, &rr, 1);
    p521_x86_sqr(hh.v, h.v);
    fe64_shl(&iv, &hh, 2);
    p521_x86_mul(jv.v, h.v, iv.v);
    p521_x86_mul(vv.v, a->x.v, iv.v);

    p521_x86_sqr(t1.v, rr.v);
    fe64_neg_shl(&t2, &vv, 1);
    fe64_add(&t2, &t1, &t2);
    fe64_sub(&x3, &t2, &jv);
    fe64_reduce_weak(&x3);

    fe64_sub(&t1, &vv, &x3);
    p521_x86_mul(t2.v, rr.v, t1.v);
    p521_x86_mul(t1.v, a->y.v, jv.v);
    fe64_neg_shl(&t1, &t1, 1);
    fe64_add(&y3, &t2, &t1);
    fe64_reduce_weak(&y3);

    fe64_add(&t1, &a->z, &h);
    p521_x86_sqr(t2.v, t1.v);
    fe64_sub_pair(&z3, &t2, &z1z1, &hh);
    fe64_reduce_weak(&z3);

    a->x = x3;
    a->y = y3;
    a->z = z3;
}

/* Fused mixed double-and-add a = 2*a + (bx, by) via co-Z (a + b) + a (11M + 7S). */
static void gej64_dbl_add_ge_xy_var(gej64 *a, const fe64 *bx, const fe64 *by) {
    fe64 z1z1, u2, s2, h, r, hh, hhh, v, w, r2, d, d2, d3, v2, rd2, l, l2, hd2, t1, t2, x3, y3, z3;
    p521_x86_sqr(z1z1.v, a->z.v);
    p521_x86_mul(u2.v, bx->v, z1z1.v);
    p521_x86_mul(t1.v, a->z.v, z1z1.v);
    p521_x86_mul(s2.v, by->v, t1.v);
    fe64_sub(&h, &u2, &a->x);
    fe64_sub(&r, &s2, &a->y);
    if (fe64_is_zero_small(&h)) {
#ifdef P521_COUNT_FALLBACKS
        __atomic_fetch_add(&g_dbl_add_h0_hits, 1, __ATOMIC_RELAXED);
#endif
        gej64_double_var(a);
        gej64_add_ge_xy_var(a, bx, by);
        return;
    }
    P521_COUNT_R0(g_dbl_add_r0_hits, fe64_is_zero_small(&r));
    p521_x86_sqr(hh.v, h.v);
    p521_x86_mul(hhh.v, h.v, hh.v);
    p521_x86_mul(v.v, a->x.v, hh.v);
    p521_x86_mul(w.v, a->y.v, hhh.v);
    p521_x86_sqr(r2.v, r.v);
    fe64_mul3(&t1, &v);
    fe64_add(&t1, &t1, &hhh);
    fe64_sub(&d, &t1, &r2);
    if (fe64_is_zero_small(&d)) {
#ifdef P521_COUNT_FALLBACKS
        __atomic_fetch_add(&g_dbl_add_d0_hits, 1, __ATOMIC_RELAXED);
#endif
        gej64_double_var(a);
        gej64_add_ge_xy_var(a, bx, by);
        return;
    }
    p521_x86_sqr(d2.v, d.v);
    p521_x86_mul(d3.v, d.v, d2.v);
    p521_x86_mul(v2.v, v.v, d2.v);
    fe64_add(&t1, &r, &d);
    p521_x86_sqr(rd2.v, t1.v);
    fe64_sub_pair(&rd2, &rd2, &r2, &d2);
    fe64_reduce_weak(&rd2);
    fe64_shl(&t1, &w, 2);
    fe64_sub(&l, &t1, &rd2);
    p521_x86_sqr(l2.v, l.v);
    fe64_shl(&t1, &d3, 2);
    fe64_add(&t1, &l2, &t1);
    fe64_neg_shl(&t2, &v2, 3);
    fe64_add(&x3, &t1, &t2);
    fe64_reduce_weak(&x3);

    fe64_shl(&t1, &v2, 2);
    fe64_sub(&t2, &t1, &x3);
    p521_x86_mul(t1.v, l.v, t2.v);
    p521_x86_mul(t2.v, w.v, d3.v);
    fe64_neg_shl(&t2, &t2, 3);
    fe64_add(&y3, &t1, &t2);
    fe64_reduce_weak(&y3);

    fe64_add(&t1, &h, &d);
    p521_x86_sqr(hd2.v, t1.v);
    fe64_sub_pair(&hd2, &hd2, &hh, &d2);
    p521_x86_mul(z3.v, a->z.v, hd2.v);

    a->x = x3;
    a->y = y3;
    a->z = z3;
}

static inline void gej64_step_signed_ge(gej64 *acc, int *need_dbl, const ge64 *tab, int16_t d) {
    const ge64 *pt = &tab[(d > 0 ? d : -d) >> 1];
    fe64 ny;
    const fe64 *py = &pt->y;
    if (d < 0) {
        fe64_neg(&ny, py);
        py = &ny;
    }
    if (*need_dbl) {
        *need_dbl = 0;
        gej64_dbl_add_ge_xy_var(acc, &pt->x, py);
    } else {
        gej64_add_ge_xy_var(acc, &pt->x, py);
    }
}

static void coz64_table_forward(fe64 *z_out, ge64 *pts, fe64 *zr,
                                size_t count, const ge64 *base) {
    fe64 one, gamma, beta, alpha, gamma2, t1, t2, rx, ry, dx, dy, z_acc;
    fe64_set_one(&one);
    p521_x86_sqr(gamma.v, base->y.v);
    p521_x86_mul(beta.v, base->x.v, gamma.v);
    fe64_sub(&t1, &base->x, &one);
    fe64_add(&t2, &base->x, &one);
    p521_x86_mul(alpha.v, t1.v, t2.v);
    fe64_mul3(&alpha, &alpha);
    p521_x86_sqr(t1.v, alpha.v);
    fe64_neg_shl(&t2, &beta, 3);
    fe64_add(&dx, &t1, &t2);
    fe64_reduce_weak(&dx);
    fe64_shl(&rx, &beta, 2);
    fe64_reduce_weak(&rx);
    fe64_sub(&t2, &rx, &dx);
    p521_x86_mul(t1.v, alpha.v, t2.v);
    p521_x86_sqr(gamma2.v, gamma.v);
    fe64_shl(&ry, &gamma2, 3);
    fe64_reduce_weak(&ry);
    fe64_sub(&dy, &t1, &ry);
    fe64_reduce_weak(&dy);
    fe64_shl(&z_acc, &base->y, 1);
    fe64_reduce_weak(&z_acc);
    for (size_t i = 1; i < count; ++i) {
        fe64 h, c, w1, w2, dyd, dd, dw, a1, t, x3, y3;
        fe64_sub(&h, &rx, &dx);
        fe64_reduce_weak(&h);
        zr[i] = h;
        p521_x86_mul(z_acc.v, z_acc.v, h.v);
        p521_x86_sqr(c.v, h.v);
        p521_x86_mul(w1.v, rx.v, c.v);
        p521_x86_mul(w2.v, dx.v, c.v);
        fe64_sub(&dyd, &ry, &dy);
        p521_x86_sqr(dd.v, dyd.v);
        fe64_sub(&dw, &w1, &w2);
        p521_x86_mul(a1.v, ry.v, dw.v);
        fe64_sub_pair(&x3, &dd, &w1, &w2);
        fe64_reduce_weak(&x3);
        fe64_sub(&t, &w1, &x3);
        p521_x86_mul(y3.v, dyd.v, t.v);
        fe64_sub(&y3, &y3, &a1);
        fe64_reduce_weak(&y3);
        pts[i].x = x3;
        pts[i].y = y3;
        if (i + 1 < count) {
            p521_x86_mul(dy.v, dy.v, dw.v);
            dx = w2;
            rx = x3;
            ry = y3;
        }
    }
    *z_out = z_acc;
}

static void coz64_table_unwind(ge64 *out, const ge64 *base,
                               const ge64 *pts, const fe64 *zr,
                               size_t count, const fe64 *inv_top) {
    fe64 inv = *inv_top;
    for (size_t i = count - 1; i >= 1; --i) {
        fe64 zi2, zi3;
        p521_x86_sqr(zi2.v, inv.v);
        p521_x86_mul(zi3.v, zi2.v, inv.v);
        p521_x86_mul(out[i].x.v, pts[i].x.v, zi2.v);
        p521_x86_mul(out[i].y.v, pts[i].y.v, zi3.v);
        if (i > 1)
            p521_x86_mul(inv.v, inv.v, zr[i].v);
    }
    out[0] = *base;
}

static void build_pair_affine_odd_tables64(ge64 p_tab[P_TABLE_SIZE], int need_p, const ge64 *p,
                                           ge64 r_tab[P_TABLE_SIZE], int need_r, const ge64 *r) {
    ge64 p_pts[P_TABLE_SIZE], r_pts[P_TABLE_SIZE];
    fe64 p_zr[P_TABLE_SIZE], r_zr[P_TABLE_SIZE];
    if (need_p && need_r) {
        fe64 zp, zr, zb, inv_b, inv_p, inv_r;
        coz64_table_forward(&zp, p_pts, p_zr, P_TABLE_SIZE, p);
        coz64_table_forward(&zr, r_pts, r_zr, P_TABLE_SIZE, r);
        p521_x86_mul(zb.v, zp.v, zr.v);
        fe64_inv(&inv_b, &zb);
        p521_x86_mul(inv_p.v, inv_b.v, zr.v);
        p521_x86_mul(inv_r.v, inv_b.v, zp.v);
        coz64_table_unwind(p_tab, p, p_pts, p_zr, P_TABLE_SIZE, &inv_p);
        coz64_table_unwind(r_tab, r, r_pts, r_zr, P_TABLE_SIZE, &inv_r);
    } else if (need_p) {
        fe64 zp, inv_p;
        coz64_table_forward(&zp, p_pts, p_zr, P_TABLE_SIZE, p);
        fe64_inv(&inv_p, &zp);
        coz64_table_unwind(p_tab, p, p_pts, p_zr, P_TABLE_SIZE, &inv_p);
    } else if (need_r) {
        fe64 zr, inv_r;
        coz64_table_forward(&zr, r_pts, r_zr, P_TABLE_SIZE, r);
        fe64_inv(&inv_r, &zr);
        coz64_table_unwind(r_tab, r, r_pts, r_zr, P_TABLE_SIZE, &inv_r);
    }
}

static void init_tables_x86(void) {
    static ge64 pts[G_TABLE_SIZE];
    static fe64 zr[G_TABLE_SIZE];
    ge64 g, g2;
    fe64 z, inv;
    fe64_from_fe(&g.x, &P521_G.x);
    fe64_from_fe(&g.y, &P521_G.y);
    fe64_from_fe(&g2.x, &P521_G2.x);
    fe64_from_fe(&g2.y, &P521_G2.y);
    coz64_table_forward(&z, pts, zr, G_TABLE_SIZE, &g);
    fe64_inv(&inv, &z);
    coz64_table_unwind(g_table64, &g, pts, zr, G_TABLE_SIZE, &inv);
    coz64_table_forward(&z, pts, zr, G_TABLE_SIZE, &g2);
    fe64_inv(&inv, &z);
    coz64_table_unwind(g2_table64, &g2, pts, zr, G_TABLE_SIZE, &inv);
}

void p521_fast_init(void) {
    p521_x86_require_cpu();
    pthread_once(&g_once, init_tables_x86);
}
#endif

const char *p521_fast_version(void) {
#if defined(P521_USE_NEON)
    return "p521-fast (9x58 + arm64 dual-lane NEON 18x29, Antipa 261-bit 4-MSM)";
#elif defined(P521_USE_X86)
    return "p521-fast (9x64 x86-64 BMI2+ADX, Antipa 261-bit 4-MSM)";
#else
    return "p521-fast (9x58 portable C, Antipa 261-bit 4-MSM)";
#endif
}

#ifdef P521_COUNT_FALLBACKS
int p521_fast_get_fallback_counts(uint64_t *h0, uint64_t *d0) {
#ifdef P521_USE_NEON
    *h0 = 0;
    *d0 = 0;
    return 0;
#else
    *h0 = __atomic_load_n(&g_dbl_add_h0_hits, __ATOMIC_RELAXED);
    *d0 = __atomic_load_n(&g_dbl_add_d0_hits, __ATOMIC_RELAXED);
    return 1;
#endif
}

/* The NEON build has no fused double-and-add, so *dbl_add stays 0 there. */
void p521_fast_get_equal_y_counts(uint64_t *add, uint64_t *dbl_add) {
    *add = __atomic_load_n(&g_add_r0_hits, __ATOMIC_RELAXED);
#ifdef P521_USE_NEON
    *dbl_add = 0;
#else
    *dbl_add = __atomic_load_n(&g_dbl_add_r0_hits, __ATOMIC_RELAXED);
#endif
}

#ifdef P521_USE_X86
/* fe64_reduce_weak on caller-supplied limbs (requires v[8] < 2^60), for the kernel-level test. */
void p521_fast_test_fe64_reduce_weak(uint64_t v[9]) {
    fe64 t;
    memcpy(t.v, v, sizeof(t.v));
    fe64_reduce_weak(&t);
    memcpy(v, t.v, sizeof(t.v));
}
#endif
#endif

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

static inline int u64_bitlen(uint64_t x) {
    if (x == 0)
        return 0;
#if defined(__GNUC__) || defined(__clang__)
    return 64 - __builtin_clzll(x);
#else
    int n = 0;
    while (x) { x >>= 1; ++n; }
    return n;
#endif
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

/* Return 1 if a >= (b << shift), both length n (b << shift fits in n limbs). */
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

/* a -= (b << shift), assuming a >= (b << shift). */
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

/* a += (b << shift), caller guarantees result fits in n limbs. */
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

/* Extract bits [shift .. shift + 62] of little-endian 9-limb integer a. */
static inline uint64_t limbs_top63(const uint64_t a[9], int shift) {
    int wi = shift >> 6;
    int bi = shift & 63;
    uint64_t v = a[wi] >> bi;
    if (bi != 0 && wi + 1 < 9)
        v |= a[wi + 1] << (64 - bi);
    return v;
}

/* out = c0 * a - c1 * b (length n, exact non-negative result guaranteed by Lehmer step). */
static void limbs_lin_sub(uint64_t *out, const uint64_t *a, const uint64_t *b,
                          uint64_t c0, uint64_t c1, int n) {
    p521_u128 ca = u128_from64(0), cb = u128_from64(0);
    uint64_t borrow = 0;
    for (int i = 0; i < n; ++i) {
        p521_u128 pa = u128_mul64(a[i], c0);
        u128_add(&pa, ca);
        uint64_t va = u128_lo(pa);
        ca = u128_from64(u128_hi(pa));

        p521_u128 pb = u128_mul64(b[i], c1);
        u128_add(&pb, cb);
        uint64_t vb = u128_lo(pb);
        cb = u128_from64(u128_hi(pb));

        uint64_t t = va - vb;
        uint64_t b1 = va < vb;
        uint64_t r = t - borrow;
        uint64_t b2 = t < borrow;
        out[i] = r;
        borrow = b1 + b2;
    }
}

/* out = c0 * a + c1 * b (length n, caller guarantees no overflow). */
static void limbs_lin_add(uint64_t *out, const uint64_t *a, const uint64_t *b,
                          uint64_t c0, uint64_t c1, int n) {
    p521_u128 carry = u128_from64(0);
    for (int i = 0; i < n; ++i) {
        p521_u128 s = carry;
        u128_add_mul(&s, a[i], c0);
        u128_add_mul(&s, b[i], c1);
        out[i] = u128_lo(s);
        carry = u128_from64(u128_hi(s));
    }
}

/*
 * Lehmer-accelerated partial Euclidean algorithm (Antipa et al. 2005): given
 * 1 <= e < n, produce 1 <= v1 < 2^260, 1 <= v2 < 2^261, and v2_neg in {0, 1}
 * such that v1 * e == (v2_neg ? -v2 : v2) (mod n).
 */
static void scalar_half_gcd(uint64_t v1[5], uint64_t v2[5], int *v2_neg, const uint64_t e[9]) {
    uint64_t ra[9], rb[9], ta[5], tb[5], na[9], nb[9], nta[5], ntb[5];
    memcpy(ra, P521_N, sizeof(ra));
    memcpy(rb, e, sizeof(rb));
    memset(ta, 0, sizeof(ta));
    memset(tb, 0, sizeof(tb));
    tb[0] = 1;
    uint64_t *r0 = ra, *r1 = rb, *t0 = ta, *t1 = tb;
    uint64_t *nr0 = na, *nr1 = nb, *nt0 = nta, *nt1 = ntb;
    int sign_r1 = 0;
    int b0 = 521;
    int b1 = limbs_bitlen(r1, 9);

    while (b1 > 261) {
        int shift = b0 - 63;
        int nlimbs = (b0 + 63) >> 6;
        uint64_t u_lo = limbs_top63(r0, shift);
        uint64_t v_lo = limbs_top63(r1, shift);
        uint64_t u_hi = u_lo + 1;
        uint64_t v_hi = v_lo + 1;
        uint64_t thresh = (shift < 261) ? (1ULL << (261 - shift)) : 0ULL;
        uint64_t A = 1, B = 0, C = 0, D = 1;
        int parity = 0, steps = 0;

        while (v_lo > thresh) {
            if (u_lo < v_hi)
                break;
            uint64_t q, nu_lo, nu_hi;
            uint64_t d_lo = u_lo - v_hi;
            uint64_t d_hi = u_hi - v_lo;
            /* Division-free fast paths for the two most common Euclidean quotients (q = 1, 2). */
            if (d_lo < v_hi) {
                if (d_hi >= v_lo)
                    break;
                q = 1;
                nu_lo = d_lo;
                nu_hi = d_hi;
            } else if (d_lo - v_hi < v_hi) {
                if (d_hi - v_lo >= v_lo)
                    break;
                q = 2;
                nu_lo = d_lo - v_hi;
                nu_hi = d_hi - v_lo;
            } else {
                q = u_lo / v_hi;
                if (q != u_hi / v_lo)
                    break;
                nu_lo = u_lo - q * v_hi;
                nu_hi = u_hi - q * v_lo;
            }
            p521_u128 nA = u128_mul64(q, C);
            p521_u128 nB = u128_mul64(q, D);
            u128_add(&nA, u128_from64(A));
            u128_add(&nB, u128_from64(B));
            if (u128_hi(nA) != 0 || u128_hi(nB) != 0 ||
                (u128_lo(nA) | u128_lo(nB)) >= (1ULL << 62))
                break;
            u_lo = v_lo; u_hi = v_hi;
            v_lo = nu_lo; v_hi = nu_hi;
            A = C; B = D; C = u128_lo(nA); D = u128_lo(nB);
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
            for (int i = nlimbs; i < 9; ++i)
                nr0[i] = nr1[i] = 0;
            limbs_lin_add(nt0, t0, t1, A, B, 5);
            limbs_lin_add(nt1, t0, t1, C, D, 5);
            uint64_t *tmp;
            tmp = r0; r0 = nr0; nr0 = tmp;
            tmp = r1; r1 = nr1; nr1 = tmp;
            tmp = t0; t0 = nt0; nt0 = tmp;
            tmp = t1; t1 = nt1; nt1 = tmp;
            sign_r1 ^= parity;
            b0 = limbs_bitlen(r0, nlimbs);
            b1 = limbs_bitlen(r1, nlimbs);
        } else {
            int sh = b0 - b1;
            if (!limbs_gte_shl(r0, r1, nlimbs, sh))
                --sh;
            limbs_sub_shl(r0, r1, nlimbs, sh);
            limbs_add_shl(t0, t1, 5, sh);
            b0 = limbs_bitlen(r0, nlimbs);
            if (b0 < b1 || (b0 == b1 && limbs_cmp(r0, r1, nlimbs) < 0)) {
                uint64_t *tr = r0; r0 = r1; r1 = tr;
                uint64_t *tt = t0; t0 = t1; t1 = tt;
                int tb_len = b0; b0 = b1; b1 = tb_len;
                sign_r1 ^= 1;
            }
        }
    }
    memcpy(v1, t1, 5 * sizeof(uint64_t));
    memcpy(v2, r1, 5 * sizeof(uint64_t));
    *v2_neg = sign_r1;
}

/* Compute out = (v1 * s) mod n, where v1 < 2^260 and s < n < 2^521. */
static void scalar_mul_half_mod_n(uint64_t out[9], const uint64_t v1[5], const uint64_t s[9]) {
    uint64_t prod[14];
    memset(prod, 0, sizeof(prod));
    for (int i = 0; i < 5; ++i) {
        p521_u128 carry = u128_from64(0);
        for (int j = 0; j < 9; ++j) {
            p521_u128 cur = u128_mul64(v1[i], s[j]);
            u128_add(&cur, u128_from64(prod[i + j]));
            u128_add(&cur, carry);
            prod[i + j] = u128_lo(cur);
            carry = u128_from64(u128_hi(cur));
        }
        prod[i + 9] = u128_lo(carry);
    }
    uint64_t hi[5];
    hi[0] = (prod[8] >> 9) | (prod[9] << 55);
    hi[1] = (prod[9] >> 9) | (prod[10] << 55);
    hi[2] = (prod[10] >> 9) | (prod[11] << 55);
    hi[3] = (prod[11] >> 9) | (prod[12] << 55);
    hi[4] = prod[12] >> 9;

    uint64_t hc[10];
    memset(hc, 0, sizeof(hc));
    for (int i = 0; i < 5; ++i) {
        p521_u128 carry = u128_from64(0);
        for (int j = 0; j < 5; ++j) {
            p521_u128 cur = u128_mul64(hi[i], P521_NC[j]);
            u128_add(&cur, u128_from64(hc[i + j]));
            u128_add(&cur, carry);
            hc[i + j] = u128_lo(cur);
            carry = u128_from64(u128_hi(cur));
        }
        hc[i + 5] = u128_lo(carry);
    }

    uint64_t carry = 0;
    for (int i = 0; i < 9; ++i) {
        uint64_t lo_i = (i == 8) ? (prod[8] & 0x1ffULL) : prod[i];
        uint64_t t = lo_i + hc[i];
        uint64_t c1 = t < lo_i;
        uint64_t r = t + carry;
        uint64_t c2 = r < t;
        out[i] = r;
        carry = c1 + c2;
    }
    while (limbs_cmp(out, P521_N, 9) >= 0)
        limbs_sub_shl(out, P521_N, 9, 0);
}

/* Compute width-w wNAF of non-negative 261-bit scalar s < 2^261 (5 limbs), zero-filling out[0..262]. */
static inline int scalar_wnaf261(int16_t out[263], const uint64_t s[5], int w) {
    memset(out, 0, 263 * sizeof(int16_t));
    const int32_t width = 1 << w;
    const int32_t half = width >> 1;
    const uint64_t mask = (uint64_t)(width - 1);
    int bit = 0, carry = 0, len = 0;
    while (bit < 261) {
        int word = bit >> 6;
        int off = bit & 63;
        uint64_t cur = s[word] >> off;
        if ((int)(cur & 1ULL) == carry) {
            uint64_t diff = carry ? ~cur : cur;
            int avail = 64 - off;
            if (bit + avail > 261)
                avail = 261 - bit;
            uint64_t m = (avail == 64) ? UINT64_MAX : ((1ULL << avail) - 1ULL);
            uint64_t masked = diff & m;
            bit += masked ? u64_ctz(masked) : avail;
            continue;
        }
        if (off + w > 64 && word + 1 < 5)
            cur |= s[word + 1] << (64 - off);
        /* (cur & 1) != carry implies d is odd; since s < 2^261, d >= half only when bit + w <= 261. */
        int32_t d = (int32_t)(cur & mask) + carry;
        if (d >= half) {
            d -= width;
            carry = 1;
        } else {
            carry = 0;
        }
        out[bit] = (int16_t)d;
        len = bit + 1;
        bit += w;
    }
    if (carry) {
        out[bit] = 1;
        len = bit + 1;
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

#ifdef P521_USE_X86
static void ge64_rhs(fe64 *rhs, const fe64 *x) {
    fe64 x2, x3, nx, nx3, t;
    p521_x86_sqr(x2.v, x->v);
    p521_x86_mul(x3.v, x2.v, x->v);
    fe64_neg(&nx, x);
    fe64_mul3(&nx3, &nx);
    fe64_add(&t, &x3, &nx3);
    fe64_add(rhs, &t, &P521_B64);
    fe64_reduce_weak(rhs);
}

__attribute__((noinline)) static int parse_compressed_x86_impl(
    p521_ge *out, const unsigned char in[P521_COMPRESSED_BYTES]) {
    if (in[0] != 0x02 && in[0] != 0x03)
        return 0;
    fe64 x, rhs, y;
    if (!fe64_from_bytes(&x, in + 1))
        return 0;
    ge64_rhs(&rhs, &x);
    if (!fe64_sqrt_inner(&y, &rhs))
        return 0;
    if ((int)(y.v[0] & 1ULL) != (in[0] & 1)) {
        fe64_neg(&y, &y);
        fe64_normalize(&y);
    }
    fe_from_fe64(&out->x, &x);
    fe_from_fe64(&out->y, &y);
    return 1;
}

int p521_parse_compressed(p521_ge *out, const unsigned char in[P521_COMPRESSED_BYTES]) {
    p521_x86_require_cpu();
    return parse_compressed_x86_impl(out, in);
}

__attribute__((noinline)) static int schnorr_core_verify_x86_impl(
    const p521_ge *pub,
    const unsigned char rx_bytes[P521_FIELD_BYTES],
    const unsigned char s_bytes[P521_FIELD_BYTES],
    const unsigned char e_bytes[P521_FIELD_BYTES]) {
    fe64 rx, rhs, ry, py2, diff;
    ge64 pub64;
    uint64_t s[9], e[9];
    if (!fe64_from_bytes(&rx, rx_bytes) ||
        !scalar_from_bytes(s, s_bytes) ||
        !scalar_from_bytes(e, e_bytes) ||
        !fe_is_canonical(&pub->x) ||
        !fe_is_canonical(&pub->y))
        return 0;
    fe64_from_fe(&pub64.x, &pub->x);
    fe64_from_fe(&pub64.y, &pub->y);
    ge64_rhs(&rhs, &pub64.x);
    p521_x86_sqr(py2.v, pub64.y.v);
    fe64_sub(&diff, &py2, &rhs);
    fe64_reduce_weak(&diff);
    if (!fe64_is_zero_std(&diff))
        return 0;

    ge64_rhs(&rhs, &rx);
    if (!fe64_sqrt_inner(&ry, &rhs))
        return 0;
    if ((ry.v[0] & 1ULL) == 0) {
        fe64_neg(&ry, &ry);
        fe64_normalize(&ry);
    }
    ge64 neg_r = {rx, ry};

    uint64_t v1[5] = {1, 0, 0, 0, 0};
    uint64_t v2[5] = {0, 0, 0, 0, 0};
    uint64_t sp[9];
    int v2_neg = 0;
    if ((e[0] | e[1] | e[2] | e[3] | e[4] | e[5] | e[6] | e[7] | e[8]) == 0) {
        memcpy(sp, s, sizeof(sp));
    } else {
        scalar_half_gcd(v1, v2, &v2_neg, e);
        scalar_mul_half_mod_n(sp, v1, s);
    }

    ge64 p_signed;
    p_signed.x = pub64.x;
    if (v2_neg)
        p_signed.y = pub64.y;
    else
        fe64_neg(&p_signed.y, &pub64.y);

    uint64_t s0[5], s1[5];
    s0[0] = sp[0]; s0[1] = sp[1]; s0[2] = sp[2]; s0[3] = sp[3];
    s0[4] = sp[4] & 0x1fULL;
    s1[0] = (sp[4] >> 5) | (sp[5] << 59);
    s1[1] = (sp[5] >> 5) | (sp[6] << 59);
    s1[2] = (sp[6] >> 5) | (sp[7] << 59);
    s1[3] = (sp[7] >> 5) | (sp[8] << 59);
    s1[4] = sp[8] >> 5;

    int16_t w_s0[263], w_s1[263], w_v2[263], w_v1[263];
    int l_s0 = scalar_wnaf261(w_s0, s0, W_G);
    int l_s1 = scalar_wnaf261(w_s1, s1, W_G);
    int l_v2 = scalar_wnaf261(w_v2, v2, W_P);
    int l_v1 = scalar_wnaf261(w_v1, v1, W_P);
    int top = l_s0;
    if (l_s1 > top) top = l_s1;
    if (l_v2 > top) top = l_v2;
    if (l_v1 > top) top = l_v1;

    ge64 p_tab[P_TABLE_SIZE], r_tab[P_TABLE_SIZE];
    int need_p = (l_v2 > 1) || (l_v2 == 1 && w_v2[0] != 1);
    int need_r = (l_v1 > 1) || (l_v1 == 1 && w_v1[0] != 1);
    if (need_p || need_r)
        build_pair_affine_odd_tables64(p_tab, need_p, &p_signed, r_tab, need_r, &neg_r);
    if (l_v2 == 1 && !need_p)
        p_tab[0] = p_signed;
    if (l_v1 == 1 && !need_r)
        r_tab[0] = neg_r;

    gej64 acc;
    acc.inf = 1;
    for (int i = top - 1; i >= 0; --i) {
        int need_dbl = !acc.inf;
        if (w_s0[i] != 0)
            gej64_step_signed_ge(&acc, &need_dbl, g_table64, w_s0[i]);
        if (w_s1[i] != 0)
            gej64_step_signed_ge(&acc, &need_dbl, g2_table64, w_s1[i]);
        if (w_v2[i] != 0)
            gej64_step_signed_ge(&acc, &need_dbl, p_tab, w_v2[i]);
        if (w_v1[i] != 0)
            gej64_step_signed_ge(&acc, &need_dbl, r_tab, w_v1[i]);
        if (need_dbl)
            gej64_double_var(&acc);
    }
    return acc.inf || fe64_is_zero_std(&acc.z);
}

int p521_schnorr_core_verify(const p521_ge *pub,
                             const unsigned char rx_bytes[P521_FIELD_BYTES],
                             const unsigned char s_bytes[P521_FIELD_BYTES],
                             const unsigned char e_bytes[P521_FIELD_BYTES]) {
    p521_fast_init();
    return schnorr_core_verify_x86_impl(pub, rx_bytes, s_bytes, e_bytes);
}
#else /* !P521_USE_X86 */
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

static void build_pair_affine_odd_tables(p521_ge p_tab[P_TABLE_SIZE], int need_p, const p521_ge *p,
                                         p521_ge r_tab[P_TABLE_SIZE], int need_r, const p521_ge *r) {
    p521_ge p_pts[P_TABLE_SIZE], r_pts[P_TABLE_SIZE];
    p521_fe p_zr[P_TABLE_SIZE], r_zr[P_TABLE_SIZE];
    if (need_p && need_r) {
        p521_fe zp, zr, zb, inv_b, inv_p, inv_r;
        coz_table_forward(&zp, p_pts, p_zr, P_TABLE_SIZE, p);
        coz_table_forward(&zr, r_pts, r_zr, P_TABLE_SIZE, r);
        fe_mul_inner(&zb, &zp, &zr);
        fe_inv_inner(&inv_b, &zb);
        fe_mul_inner(&inv_p, &inv_b, &zr);
        fe_mul_inner(&inv_r, &inv_b, &zp);
        coz_table_unwind(p_tab, p, p_pts, p_zr, P_TABLE_SIZE, &inv_p);
        coz_table_unwind(r_tab, r, r_pts, r_zr, P_TABLE_SIZE, &inv_r);
    } else if (need_p) {
        p521_fe zp, inv_p;
        coz_table_forward(&zp, p_pts, p_zr, P_TABLE_SIZE, p);
        fe_inv_inner(&inv_p, &zp);
        coz_table_unwind(p_tab, p, p_pts, p_zr, P_TABLE_SIZE, &inv_p);
    } else if (need_r) {
        p521_fe zr, inv_r;
        coz_table_forward(&zr, r_pts, r_zr, P_TABLE_SIZE, r);
        fe_inv_inner(&inv_r, &zr);
        coz_table_unwind(r_tab, r, r_pts, r_zr, P_TABLE_SIZE, &inv_r);
    }
}

#ifndef P521_USE_NEON
static inline void gej_step_signed_ge(p521_gej *acc, int *need_dbl, const p521_ge *tab, int16_t d) {
    const p521_ge *pt = &tab[(d > 0 ? d : -d) >> 1];
    p521_fe ny;
    const p521_fe *py = &pt->y;
    if (d < 0) {
        fe_neg_bias(&ny, py, 2);
        py = &ny;
    }
    if (*need_dbl) {
        *need_dbl = 0;
        gej_dbl_add_ge_xy_var(acc, &pt->x, py);
    } else {
        gej_add_ge_xy_var(acc, acc, &pt->x, py);
    }
}
#endif

int p521_schnorr_core_verify(const p521_ge *pub,
                             const unsigned char rx_bytes[P521_FIELD_BYTES],
                             const unsigned char s_bytes[P521_FIELD_BYTES],
                             const unsigned char e_bytes[P521_FIELD_BYTES]) {
    p521_fast_init();
    p521_fe rx, x2, x3, x3m, rhs, ry;
    uint64_t s[9], e[9];
    if (!p521_fe_from_bytes(&rx, rx_bytes) ||
        !scalar_from_bytes(s, s_bytes) ||
        !scalar_from_bytes(e, e_bytes) ||
        !ge_is_on_curve(pub))
        return 0;

    /* Lift rx to -R, where R is the unique curve point with x == rx and even y. */
    fe_sqr_inner(&x2, &rx);
    fe_mul_inner(&x3, &x2, &rx);
    fe_scale(&x3m, &rx, 3);
    fe_sub_bias(&rhs, &x3, &x3m, 4);
    fe_add_raw(&rhs, &rhs, &P521_B);
    fe_reduce_fast(&rhs);
    if (!fe_sqrt_inner(&ry, &rhs))
        return 0;
    if ((ry.v[0] & 1ULL) == 0) {
        fe_neg_bias(&ry, &ry, 1);
        fe_normalize_inner(&ry);
    }
    p521_ge neg_r = {rx, ry};

    /* Decompose v1 * e == +-v2 (mod n) with 1 <= v1 < 2^260, v2 < 2^261. */
    uint64_t v1[5] = {1, 0, 0, 0, 0};
    uint64_t v2[5] = {0, 0, 0, 0, 0};
    uint64_t sp[9];
    int v2_neg = 0;
    if ((e[0] | e[1] | e[2] | e[3] | e[4] | e[5] | e[6] | e[7] | e[8]) == 0) {
        memcpy(sp, s, sizeof(sp));
    } else {
        scalar_half_gcd(v1, v2, &v2_neg, e);
        scalar_mul_half_mod_n(sp, v1, s);
    }

    p521_ge p_signed;
    if (v2_neg)
        p_signed = *pub;
    else
        ge_neg(&p_signed, pub);

    /* Split sp = s0 + 2^261 * s1 and verify s0*G + s1*G2 + v2*p_signed + v1*(-R) == O. */
    uint64_t s0[5], s1[5];
    s0[0] = sp[0]; s0[1] = sp[1]; s0[2] = sp[2]; s0[3] = sp[3];
    s0[4] = sp[4] & 0x1fULL;
    s1[0] = (sp[4] >> 5) | (sp[5] << 59);
    s1[1] = (sp[5] >> 5) | (sp[6] << 59);
    s1[2] = (sp[6] >> 5) | (sp[7] << 59);
    s1[3] = (sp[7] >> 5) | (sp[8] << 59);
    s1[4] = sp[8] >> 5;

    int16_t w_s0[263], w_s1[263], w_v2[263], w_v1[263];
    int l_s0 = scalar_wnaf261(w_s0, s0, W_G);
    int l_s1 = scalar_wnaf261(w_s1, s1, W_G);
    int l_v2 = scalar_wnaf261(w_v2, v2, W_P);
    int l_v1 = scalar_wnaf261(w_v1, v1, W_P);
    int top = l_s0;
    if (l_s1 > top) top = l_s1;
    if (l_v2 > top) top = l_v2;
    if (l_v1 > top) top = l_v1;

    p521_ge p_tab[P_TABLE_SIZE], r_tab[P_TABLE_SIZE];
    int need_p = (l_v2 > 1) || (l_v2 == 1 && w_v2[0] != 1);
    int need_r = (l_v1 > 1) || (l_v1 == 1 && w_v1[0] != 1);
    if (need_p || need_r)
        build_pair_affine_odd_tables(p_tab, need_p, &p_signed, r_tab, need_r, &neg_r);
    if (l_v2 == 1 && !need_p)
        p_tab[0] = p_signed;
    if (l_v1 == 1 && !need_r)
        r_tab[0] = neg_r;

    p521_gej acc;
    acc.inf = 1;
#ifdef P521_USE_NEON
    p521_fe acc_z2;
    fe_set_one(&acc_z2);
    for (int i = top - 1; i >= 0; --i) {
        if (!acc.inf)
            gej_double_z2_neon(&acc, &acc_z2);
        if (w_s0[i] != 0)
            gej_add_signed_ge_z2_neon(&acc, &acc_z2, g_table, w_s0[i]);
        if (w_s1[i] != 0)
            gej_add_signed_ge_z2_neon(&acc, &acc_z2, g2_table, w_s1[i]);
        if (w_v2[i] != 0)
            gej_add_signed_ge_z2_neon(&acc, &acc_z2, p_tab, w_v2[i]);
        if (w_v1[i] != 0)
            gej_add_signed_ge_z2_neon(&acc, &acc_z2, r_tab, w_v1[i]);
    }
#else
    for (int i = top - 1; i >= 0; --i) {
        int need_dbl = !acc.inf;
        if (w_s0[i] != 0)
            gej_step_signed_ge(&acc, &need_dbl, g_table, w_s0[i]);
        if (w_s1[i] != 0)
            gej_step_signed_ge(&acc, &need_dbl, g2_table, w_s1[i]);
        if (w_v2[i] != 0)
            gej_step_signed_ge(&acc, &need_dbl, p_tab, w_v2[i]);
        if (w_v1[i] != 0)
            gej_step_signed_ge(&acc, &need_dbl, r_tab, w_v1[i]);
        if (need_dbl)
            gej_double_var(&acc, &acc);
    }
#endif
    return acc.inf || p521_fe_is_zero(&acc.z);
}
#endif /* P521_USE_X86 */

int p521_schnorr_verify_compressed(const unsigned char pub[P521_COMPRESSED_BYTES],
                                   const unsigned char rx[P521_FIELD_BYTES],
                                   const unsigned char s[P521_FIELD_BYTES],
                                   const unsigned char e[P521_FIELD_BYTES]) {
    p521_ge pt;
    if (!p521_parse_compressed(&pt, pub))
        return 0;
    return p521_schnorr_core_verify(&pt, rx, s, e);
}
