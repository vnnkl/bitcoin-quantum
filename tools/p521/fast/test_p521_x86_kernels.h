/*
 * Kernel-level test for p521_fast_x86.S. Included once by test_p521_fast.c, in the fast-x86 build.
 *
 * Inputs from real verifications take the kernels' carry branch about once in 2^49 calls, so
 * running signatures does not test it. This file calls p521_x86_mul, p521_x86_sqr and
 * p521_x86_sqrn directly and compares all nine output limbs with a BIGNUM model of the reduction
 * the assembly performs on the integer product N:
 *
 *   T = (N mod 2^521) + (N >> 521),   M = T mod 2^521,   fold = T >> 521,
 *   S = M + fold,                     result = (S mod 2^521) + (S >> 521).
 *
 * "carry" below means limb 0 of M plus fold does not fit 64 bits, which is the out-of-line branch
 * (REDUCE_P521_COLD). "second wrap" means S >= 2^521: the carry runs through every limb and one
 * more unit folds back into limb 0.
 *
 * Inputs that reach those cases are built from the residue t = N mod p. With M0 a value whose
 * limb 0 is all ones and whose limbs 1..chain are all ones, t = M0 + 1 + e gives a carry exactly
 * when 0 <= e < fold, and stops the carry after `chain` limbs. chain = 8 sets every bit up to 520
 * and gives the second wrap. e = -1 is the nearest input that does not carry. For a multiplication
 * x = t / y mod p, for a squaring x = sqrt(t), and a multiple of p is added to either to cover
 * unreduced inputs up to the kernels' limit (top limb <= 0xffff).
 *
 * fe64_reduce_weak has the same carry and is tested the same way through a test-only wrapper.
 */
#ifndef TEST_P521_X86_KERNELS_H
#define TEST_P521_X86_KERNELS_H

__attribute__((visibility("hidden")))
extern void p521_x86_mul(uint64_t r[9], const uint64_t x[9], const uint64_t y[9]);
__attribute__((visibility("hidden")))
extern void p521_x86_sqr(uint64_t r[9], const uint64_t x[9]);
__attribute__((visibility("hidden")))
extern void p521_x86_sqrn(uint64_t r[9], const uint64_t x[9], int n);
extern void p521_fast_test_fe64_reduce_weak(uint64_t v[9]);

enum { K_MUL = 0, K_SQR = 1, K_SQRN = 2, K_WEAK = 3, K_OPS = 4 };
enum { K_CARRY = 1, K_SECOND = 2 };

typedef struct {
    const BIGNUM *p;
    BIGNUM *e519; /* 2^519 = (p + 1) / 4, the square-root exponent */
    BN_CTX *ctx;
    size_t checks;
    size_t carry[K_OPS], second[K_OPS], near_miss[K_OPS];
    size_t chain_carry[K_OPS][9]; /* carries by the number of all-ones limbs above limb 0 */
    size_t reduced_carry[2];      /* mul / sqr carries with both inputs <= p */
    size_t late_carry;            /* p521_x86_sqrn carries after its first squaring */
} ktest;

/* Largest multiple of p added to an input, and largest top limb of a random input, per class:
 * reduced inputs, the range the verifier passes (up to 7p), and the kernels' documented limit. */
static const struct {
    uint64_t mult_max;
    uint64_t top;
} K_CLASS[3] = {{0, 0x1ff}, {6, 0xdff}, {126, 0xffff}};

#define KOK(expr)                                                   \
    do {                                                            \
        if (!(expr))                                                \
            fail("BIGNUM operation failed in the kernel test", -1); \
    } while (0)

static void k_from_limbs(BIGNUM *out, const uint64_t v[9]) {
    unsigned char buf[72];
    for (int i = 0; i < 9; ++i)
        for (int j = 0; j < 8; ++j)
            buf[8 * i + j] = (unsigned char)(v[i] >> (8 * j));
    KOK(BN_lebin2bn(buf, sizeof(buf), out));
}

static void k_to_limbs(uint64_t v[9], const BIGNUM *a) {
    unsigned char buf[72];
    if (BN_is_negative(a) || BN_bn2lebinpad(a, buf, sizeof(buf)) != (int)sizeof(buf))
        fail("kernel test value does not fit nine limbs", -1);
    for (int i = 0; i < 9; ++i) {
        v[i] = 0;
        for (int j = 0; j < 8; ++j)
            v[i] |= (uint64_t)buf[8 * i + j] << (8 * j);
    }
}

static void k_low_bits(BIGNUM *out, const BIGNUM *a, int nbits) {
    KOK(BN_copy(out, a));
    if (BN_num_bits(out) > nbits)
        KOK(BN_mask_bits(out, nbits));
}

/* out = (S mod 2^521) + (S >> 521) for S = m + fold, with m < 2^521. Returns K_CARRY / K_SECOND. */
static int k_fold(BIGNUM *out, const BIGNUM *m, const BIGNUM *fold, BN_CTX *ctx) {
    int flags = 0;
    BN_CTX_start(ctx);
    BIGNUM *lo = BN_CTX_get(ctx), *s = BN_CTX_get(ctx), *hi = BN_CTX_get(ctx);
    KOK(hi);
    k_low_bits(lo, m, 64);
    KOK(BN_add(lo, lo, fold));
    if (BN_num_bits(lo) > 64)
        flags |= K_CARRY;
    KOK(BN_add(s, m, fold));
    KOK(BN_rshift(hi, s, 521));
    if (!BN_is_zero(hi)) {
        if (!(flags & K_CARRY) || !BN_is_one(hi))
            fail("kernel model: a wrap past bit 520 without a limb-0 carry", -1);
        flags |= K_SECOND;
    }
    k_low_bits(out, s, 521);
    KOK(BN_add(out, out, hi));
    BN_CTX_end(ctx);
    return flags;
}

/* The kernels' exact result for the integer product n, and fold = T >> 521. */
static int k_model(BIGNUM *out, BIGNUM *fold, const BIGNUM *n, BN_CTX *ctx) {
    BN_CTX_start(ctx);
    BIGNUM *t = BN_CTX_get(ctx), *m = BN_CTX_get(ctx);
    KOK(m);
    k_low_bits(t, n, 521);
    KOK(BN_rshift(m, n, 521));
    KOK(BN_add(t, t, m));
    k_low_bits(m, t, 521);
    KOK(BN_rshift(fold, t, 521));
    int flags = k_fold(out, m, fold, ctx);
    BN_CTX_end(ctx);
    return flags;
}

static void k_expect(const char *what, const uint64_t got[9], const BIGNUM *want, long idx) {
    uint64_t w[9];
    k_to_limbs(w, want);
    if (memcmp(got, w, sizeof(w)) != 0 || got[8] > 0x1ff)
        fail(what, idx);
}

static void k_count(ktest *k, int op, int flags, int chain) {
    if (flags & K_CARRY) {
        k->carry[op]++;
        if (chain >= 0)
            k->chain_carry[op][chain]++;
    }
    if (flags & K_SECOND)
        k->second[op]++;
}

static int k_check_mul(ktest *k, const uint64_t x[9], const uint64_t y[9], long idx) {
    uint64_t r[9], t[9];
    BN_CTX_start(k->ctx);
    BIGNUM *bx = BN_CTX_get(k->ctx), *by = BN_CTX_get(k->ctx), *n = BN_CTX_get(k->ctx);
    BIGNUM *want = BN_CTX_get(k->ctx), *fold = BN_CTX_get(k->ctx);
    KOK(fold);
    k_from_limbs(bx, x);
    k_from_limbs(by, y);
    KOK(BN_mul(n, bx, by, k->ctx));
    int flags = k_model(want, fold, n, k->ctx);
    p521_x86_mul(r, x, y);
    k_expect("p521_x86_mul differs from the model", r, want, idx);
    p521_x86_mul(r, y, x);
    k_expect("p521_x86_mul with swapped operands differs from the model", r, want, idx);
    memcpy(t, x, sizeof(t));
    p521_x86_mul(t, t, y);
    k_expect("p521_x86_mul with r aliasing x differs from the model", t, want, idx);
    memcpy(t, y, sizeof(t));
    p521_x86_mul(t, x, t);
    k_expect("p521_x86_mul with r aliasing y differs from the model", t, want, idx);
    BN_CTX_end(k->ctx);
    k->checks += 4;
    return flags;
}

static int k_check_sqr(ktest *k, const uint64_t x[9], long idx) {
    uint64_t r[9], t[9];
    BN_CTX_start(k->ctx);
    BIGNUM *bx = BN_CTX_get(k->ctx), *n = BN_CTX_get(k->ctx);
    BIGNUM *want = BN_CTX_get(k->ctx), *fold = BN_CTX_get(k->ctx);
    KOK(fold);
    k_from_limbs(bx, x);
    KOK(BN_sqr(n, bx, k->ctx));
    int flags = k_model(want, fold, n, k->ctx);
    p521_x86_sqr(r, x);
    k_expect("p521_x86_sqr differs from the model", r, want, idx);
    memcpy(t, x, sizeof(t));
    p521_x86_sqr(t, t);
    k_expect("p521_x86_sqr with r aliasing x differs from the model", t, want, idx);
    p521_x86_mul(r, x, x);
    k_expect("p521_x86_mul(x, x) differs from the model", r, want, idx);
    p521_x86_sqrn(r, x, 1);
    k_expect("p521_x86_sqrn with n = 1 differs from the model", r, want, idx);
    BN_CTX_end(k->ctx);
    k->checks += 4;
    return flags;
}

/* n squarings in a row: the model is applied to each kernel output in turn. */
static void k_check_sqrn(ktest *k, const uint64_t x[9], int n, long idx) {
    uint64_t r[9], t[9];
    BN_CTX_start(k->ctx);
    BIGNUM *cur = BN_CTX_get(k->ctx), *sq = BN_CTX_get(k->ctx), *fold = BN_CTX_get(k->ctx);
    KOK(fold);
    k_from_limbs(cur, x);
    for (int i = 0; i < n; ++i) {
        KOK(BN_sqr(sq, cur, k->ctx));
        int flags = k_model(cur, fold, sq, k->ctx);
        k_count(k, K_SQRN, flags, -1);
        if (i > 0 && (flags & K_CARRY))
            k->late_carry++;
    }
    p521_x86_sqrn(r, x, n);
    k_expect("p521_x86_sqrn differs from the model", r, cur, idx);
    memcpy(t, x, sizeof(t));
    p521_x86_sqrn(t, t, n);
    k_expect("p521_x86_sqrn with r aliasing x differs from the model", t, cur, idx);
    memcpy(t, x, sizeof(t));
    for (int i = 0; i < n; ++i)
        p521_x86_sqr(t, t);
    k_expect("n calls of p521_x86_sqr differ from the model", t, cur, idx);
    BN_CTX_end(k->ctx);
    k->checks += 3;
}

static void k_rand9(rng_t *rng, uint64_t v[9], uint64_t top) {
    for (int i = 0; i < 8; ++i) {
        uint64_t r = rng_u64(rng);
        unsigned sel = (unsigned)(rng_u64(rng) & 15);
        v[i] = sel == 0 ? 0 : sel == 1 ? UINT64_MAX : r;
    }
    uint64_t r = rng_u64(rng);
    v[8] = (r & 3) == 0 ? top : (r >> 2) % (top + 1);
}

/* The four choices of e in t = M0 + 1 + e: the exact boundary, one above, the near miss, small. */
static int k_pick_e(rng_t *rng, int esel) {
    return esel == 0 ? 0 : esel == 1 ? 1 : esel == 2 ? -1 : (int)(rng_u64(rng) & 7);
}

/* t = (M0 + 1 + e) mod p, where M0 has limb 0 and limbs 1..chain all ones (chain 8: all 521 bits). */
static void k_target(ktest *k, BIGNUM *t, rng_t *rng, int chain, int e) {
    uint64_t v[9];
    for (int i = 0; i < 9; ++i)
        v[i] = rng_u64(rng);
    v[0] = UINT64_MAX;
    for (int i = 1; i <= chain && i < 8; ++i)
        v[i] = UINT64_MAX;
    v[8] = chain == 8 ? 0x1ff : (v[8] & 0x1fe);
    k_from_limbs(t, v);
    if (e >= 0)
        KOK(BN_add_word(t, (BN_ULONG)e + 1));
    KOK(BN_nnmod(t, t, k->p, k->ctx));
}

static void k_add_multiple_of_p(ktest *k, BIGNUM *x, uint64_t mult) {
    BN_CTX_start(k->ctx);
    BIGNUM *mp = BN_CTX_get(k->ctx);
    KOK(mp);
    KOK(BN_set_word(mp, (BN_ULONG)mult));
    KOK(BN_mul(mp, mp, k->p, k->ctx));
    KOK(BN_add(x, x, mp));
    BN_CTX_end(k->ctx);
}

static void k_mul_case(ktest *k, rng_t *rng, int cls, int chain, int esel, long idx) {
    uint64_t x[9], y[9];
    int usable = 0, e = k_pick_e(rng, esel);
    BN_CTX_start(k->ctx);
    BIGNUM *by = BN_CTX_get(k->ctx), *t = BN_CTX_get(k->ctx), *xb = BN_CTX_get(k->ctx);
    KOK(xb);
    k_rand9(rng, y, K_CLASS[cls].top);
    k_from_limbs(by, y);
    KOK(BN_nnmod(t, by, k->p, k->ctx));
    if (!BN_is_zero(t)) {
        KOK(BN_mod_inverse(xb, t, k->p, k->ctx));
        k_target(k, t, rng, chain, e);
        KOK(BN_mod_mul(xb, t, xb, k->p, k->ctx));
        k_add_multiple_of_p(k, xb, rng_u64(rng) % (K_CLASS[cls].mult_max + 1));
        k_to_limbs(x, xb);
        usable = 1;
    }
    BN_CTX_end(k->ctx);
    if (!usable)
        return;
    int flags = k_check_mul(k, x, y, idx);
    k_count(k, K_MUL, flags, chain);
    if (cls == 0 && (flags & K_CARRY))
        k->reduced_carry[K_MUL]++;
    if (e < 0 && !(flags & K_CARRY))
        k->near_miss[K_MUL]++;
}

/* x with x^2 = t mod p for a target t as in k_target, plus mult * p. qr_root keeps the root that
 * is itself a square, so a chain of square roots can be taken from it. Returns 0 if no t was a
 * square within the attempts (for chain 8 there is one t per e, so that can happen). */
static int k_solve_sqr(ktest *k, rng_t *rng, uint64_t x[9], uint64_t mult, int chain, int e, int qr_root) {
    int found = 0;
    BN_CTX_start(k->ctx);
    BIGNUM *t = BN_CTX_get(k->ctx), *root = BN_CTX_get(k->ctx), *chk = BN_CTX_get(k->ctx);
    KOK(chk);
    for (int attempt = 0; attempt < 8 && !found; ++attempt) {
        k_target(k, t, rng, chain, e);
        KOK(BN_mod_exp(root, t, k->e519, k->p, k->ctx));
        KOK(BN_mod_sqr(chk, root, k->p, k->ctx));
        if (BN_cmp(chk, t) != 0)
            continue;
        if (!qr_root && (rng_u64(rng) & 1) && !BN_is_zero(root))
            KOK(BN_sub(root, k->p, root));
        k_add_multiple_of_p(k, root, mult);
        k_to_limbs(x, root);
        found = 1;
    }
    BN_CTX_end(k->ctx);
    return found;
}

static void k_sqr_case(ktest *k, rng_t *rng, int cls, int chain, int esel, long idx) {
    uint64_t x[9];
    int e = k_pick_e(rng, esel);
    /* A reduced input squared has fold <= 1; larger multiples of p are needed for larger e. */
    uint64_t mult = rng_u64(rng) % (K_CLASS[cls].mult_max + 1);
    if (!k_solve_sqr(k, rng, x, mult, chain, e, 0))
        return;
    int flags = k_check_sqr(k, x, idx);
    k_count(k, K_SQR, flags, chain);
    if (cls == 0 && (flags & K_CARRY))
        k->reduced_carry[K_SQR]++;
    if (e < 0 && !(flags & K_CARRY))
        k->near_miss[K_SQR]++;
}

/* An input whose squaring number `at` (0-based) in a run of p521_x86_sqrn lands on the carry
 * boundary: solve for the reduced input of that squaring, then take `at` square roots of it. */
static void k_sqrn_case(ktest *k, rng_t *rng, int cls, int n, int at, long idx) {
    uint64_t x[9];
    uint64_t mult = rng_u64(rng) % (K_CLASS[cls].mult_max + 1);
    int chain = (int)(rng_u64(rng) % 8);
    if (!k_solve_sqr(k, rng, x, at == 0 ? mult : 0, chain, 0, at != 0))
        return;
    if (at != 0) {
        BN_CTX_start(k->ctx);
        BIGNUM *z = BN_CTX_get(k->ctx);
        KOK(z);
        k_from_limbs(z, x);
        for (int i = 0; i < at; ++i)
            KOK(BN_mod_exp(z, z, k->e519, k->p, k->ctx));
        k_add_multiple_of_p(k, z, mult);
        k_to_limbs(x, z);
        BN_CTX_end(k->ctx);
    }
    k_check_sqrn(k, x, n, idx);
}

static void k_weak_case(ktest *k, rng_t *rng, uint64_t fold, int chain, int esel, long idx) {
    uint64_t v[9];
    for (int i = 0; i < 9; ++i)
        v[i] = rng_u64(rng);
    /* limb 0 = 2^64 - d: d = fold is the exact boundary, d = 1 the largest carry, d = fold + 1 the
     * near miss. */
    uint64_t d = esel == 0 ? fold : esel == 1 ? 1 : esel == 2 ? fold + 1 : 1 + rng_u64(rng) % fold;
    v[0] = 0 - d;
    for (int i = 1; i <= chain && i < 8; ++i)
        v[i] = UINT64_MAX;
    v[8] = chain == 8 ? 0x1ff : (v[8] & 0x1fe);
    BN_CTX_start(k->ctx);
    BIGNUM *m = BN_CTX_get(k->ctx), *f = BN_CTX_get(k->ctx), *want = BN_CTX_get(k->ctx);
    KOK(want);
    k_from_limbs(m, v);
    KOK(BN_set_word(f, (BN_ULONG)fold));
    int flags = k_fold(want, m, f, k->ctx);
    v[8] |= fold << 9;
    p521_fast_test_fe64_reduce_weak(v);
    k_expect("fe64_reduce_weak differs from the model", v, want, idx);
    BN_CTX_end(k->ctx);
    k->checks++;
    k_count(k, K_WEAK, flags, chain);
    if (esel == 2 && !(flags & K_CARRY))
        k->near_miss[K_WEAK]++;
}

static void k_edge_inputs(ktest *k) {
    uint64_t e[10][9];
    memset(e, 0, sizeof(e));
    e[1][0] = 1;
    e[2][0] = 2;
    for (int i = 0; i < 8; ++i) {
        e[3][i] = e[4][i] = e[5][i] = e[6][i] = e[7][i] = UINT64_MAX;
        e[8][i] = 0;
        e[9][i] = 0x8000000000000000ULL;
    }
    e[3][8] = 0x1ff;        /* p */
    e[4][8] = 0x1ff;        /* p - 1 */
    e[4][0] = UINT64_MAX - 1;
    e[5][8] = 0xdff;        /* 2^524-ish: the verifier's largest top limb, every lower bit set */
    e[6][8] = 0xffff;       /* the largest input the kernels accept */
    e[7][8] = 0;            /* 2^512 - 1 */
    e[8][8] = 0xffff;       /* only the top limb */
    e[9][8] = 0x8000;
    for (int i = 0; i < 10; ++i) {
        k_count(k, K_SQR, k_check_sqr(k, e[i], i), -1);
        k_check_sqrn(k, e[i], 7, i);
        for (int j = 0; j < 10; ++j)
            k_count(k, K_MUL, k_check_mul(k, e[i], e[j], i * 10 + j), -1);
    }
}

static void k_require(size_t got, size_t min, const char *what, long idx) {
    if (got < min)
        fail(what, idx);
}

static void test_x86_kernels(ktest *k, const BIGNUM *p, BN_CTX *ctx) {
    static const uint64_t weak_folds[] = {1, 2, 6, 7, 0x7f, 0x4000, (1ULL << 51) - 1};
    rng_t rng;
    long idx = 0;
    memset(k, 0, sizeof(*k));
    k->p = p;
    k->ctx = ctx;
    k->e519 = BN_new();
    KOK(k->e519 && BN_set_bit(k->e519, 519));
    rng_seed(&rng, 0x521c01dca221ULL);

    k_edge_inputs(k);
    for (int rep = 0; rep < 48; ++rep)
        for (int cls = 0; cls < 3; ++cls)
            for (int chain = 0; chain <= 8; ++chain)
                for (int esel = 0; esel < 4; ++esel) {
                    k_mul_case(k, &rng, cls, chain, esel, idx++);
                    k_sqr_case(k, &rng, cls, chain, esel, idx++);
                }
    for (int rep = 0; rep < 3000; ++rep) {
        uint64_t x[9], y[9];
        int cls = rep % 3;
        k_rand9(&rng, x, K_CLASS[cls].top);
        k_rand9(&rng, y, K_CLASS[(rep / 3) % 3].top);
        k_count(k, K_MUL, k_check_mul(k, x, y, idx++), -1);
        k_count(k, K_SQR, k_check_sqr(k, x, idx++), -1);
        k_check_sqrn(k, x, 2 + rep % 7, idx++);
    }
    for (int rep = 0; rep < 600; ++rep) {
        int n = 1 + (int)(rng_u64(&rng) % 7);
        k_sqrn_case(k, &rng, rep % 3, n, (int)(rng_u64(&rng) % (uint64_t)n), idx++);
    }
    for (int rep = 0; rep < 6; ++rep) { /* the length the verifier's square root uses */
        uint64_t x[9];
        k_rand9(&rng, x, K_CLASS[rep % 3].top);
        k_check_sqrn(k, x, 519, idx++);
    }
    for (int rep = 0; rep < 16; ++rep)
        for (size_t fi = 0; fi < sizeof(weak_folds) / sizeof(weak_folds[0]); ++fi)
            for (int chain = 0; chain <= 8; ++chain)
                for (int esel = 0; esel < 4; ++esel)
                    k_weak_case(k, &rng, weak_folds[fi], chain, esel, idx++);

    for (int op = 0; op < K_OPS; ++op) {
        if (op == K_SQRN)
            continue;
        for (int chain = 0; chain < 8; ++chain)
            k_require(k->chain_carry[op][chain], 50, "kernel test: too few carries for a chain length", op * 10 + chain);
        k_require(k->second[op], 50, "kernel test: too few second wraps", op);
        k_require(k->near_miss[op], 50, "kernel test: too few near misses", op);
    }
    k_require(k->reduced_carry[K_MUL], 50, "kernel test: too few carries with reduced mul inputs", -1);
    k_require(k->reduced_carry[K_SQR], 50, "kernel test: too few carries with reduced sqr inputs", -1);
    k_require(k->late_carry, 50, "kernel test: too few carries after the first squaring of sqrn", -1);
    BN_free(k->e519);
    k->e519 = NULL;
}

#endif /* TEST_P521_X86_KERNELS_H */
