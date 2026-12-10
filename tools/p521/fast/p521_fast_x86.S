/*
 * Variable-time x86-64 (BMI2 + ADX) field multiply and square kernels modulo
 * p = 2^521 - 1 on saturated 9x64-bit limbs (System V AMD64 ABI).
 *
 * Representation: x = sum_{i=0}^{8} x[i] * 2^(64*i).
 *   Input precondition:  x[0..7] (and y[0..7]) arbitrary uint64_t;
 *                        x[8] (and y[8]) <= 0xffff (16 bits, i.e. x < 2^528).
 *   Output postcondition: r[0..7] arbitrary uint64_t, r[8] in [0, 0x1ff]
 *                         (i.e. 0 <= r <= p = 2^521 - 1), r == x*y or x^2 (mod p).
 *   Aliasing: r may freely alias x and/or y (all input words are read before r is written).
 *
 * Overflow proof for x[8], y[8] <= 0xffff:
 *   - 8x8 product low half in 0(%rsp)..56(%rsp) (< 2^512), high half in (%r15..%r8) <= 2^512 - 2.
 *   - Adding x[8]*y[0..7] and y[8]*x[0..7] plus x[8]*y[8] <= (2^16 - 1)^2 yields total high half
 *     H = floor(x*y / 2^512) < 2^544, so top register %rbp <= 2^32 - 1 < 2^33.
 *   - For squaring, 2*x[8] <= 0x1fffe (addq clears CF and OF), x[8]^2 < 2^32, so %rbp < 2^32.
 *   - Rotating H right by 9 bits and folding (r8 & 0x1ff) into %rbp leaves %rbp <= 0x8001fe.
 *   - Adding L = 0(%rsp)..56(%rsp) leaves %rbp <= 0x8001ff, so fold = (%rbp >> 9) <= 0x4000.
 *   - Adding fold into %r8 wraps %r8 only with probability <= 2^-49 for canonical inputs (<= 2^-50
 *     for x, y <= p, <= 2^-50..2^-49 for small multiples). When it wraps, %r8 < fold <= 0x4000,
 *     so propagating carry through %r9..%r15,%rbp and folding a possible bit-9 carry (<= 1) into
 *     %r8 gives %r8 <= 0x4000 < 2^64 and cannot carry again.
 *
 * Provenance: the multiplication and squaring bodies, from the 8x8 rotating-window
 * mulx/adcx/adox product through the top-limb cross terms and the 9-bit rotation, are
 * copied from AWS s2n-bignum's x86_att/p521/bignum_mul_p521.S and bignum_sqr_p521.S
 * (Copyright Amazon.com, Inc. or its affiliates; SPDX-License-Identifier:
 * Apache-2.0 OR ISC OR MIT-0). What differs is the tail and the contract. s2n-bignum
 * assumes reduced inputs and returns a value below p in constant time with a 9-limb sbb
 * normalization. Because this verifier is intentionally variable-time, that tail is
 * replaced here by folding (%rbp >> 9) into %r8 with a cold out-of-line carry propagation
 * branch, and the wider input contract above (top limb up to 0xffff, output up to p) is
 * this file's own, not s2n-bignum's. p521_x86_sqrn keeps the working element on the stack
 * across repeated squarings to avoid per-iteration prologue/epilogue and call overhead
 * during sqrt.
 *
 * SECURITY WARNING: Verification-only and intentionally variable-time.
 */

#if !defined(__x86_64__)
#error "p521_fast_x86.S requires x86-64"
#endif
#if defined(_WIN32) || defined(__CYGWIN__)
#error "p521_fast_x86.S implements the System V AMD64 ABI only"
#endif

#ifdef __APPLE__
#define P521_SYM(name) _##name
#define P521_FUNC_META(name) .private_extern P521_SYM(name)
#define P521_FUNC_SIZE(name)
#else
#define P521_SYM(name) name
#define P521_FUNC_META(name) .hidden name; .type name, @function
#define P521_FUNC_SIZE(name) .size name, .-name
#endif

#ifdef __CET__
#define P521_ENDBR endbr64
#else
#define P521_ENDBR
#endif

.text

/* Multiply-accumulate %rdx * mem into (hi, lo) along dual CF/OF carry chains. */
#define MULPADD_M(hi, lo, mem) \
    mulxq   mem, %rax, %rbx ;  \
    adcxq   %rax, lo ;         \
    adoxq   %rbx, hi

/* Same for squaring helpers using %rcx as the high-product scratch register. */
#define SQRPADD(hi, lo, mem)   \
    mulxq   mem, %rax, %rcx ;  \
    adcxq   %rax, lo ;         \
    adoxq   %rcx, hi

/* Same when hi is freshly initialized by the high product and %rbp == 0. */
#define SQRPADE(hi, lo, mem)   \
    mulxq   mem, %rax, hi ;    \
    adcxq   %rax, lo ;         \
    adoxq   %rbp, hi

/* One operand-scanning row of 8 limbs: accumulate (%rdx) * x[0..7] into w0..w7. */
#define MUL_ROW(yoff, spoff, w0, w1, w2, w3, w4, w5, w6, w7) \
    movq    yoff(%rcx), %rdx ;  \
    xorl    %ebp, %ebp ;        \
    mulxq   0(%rsi), %rax, %rbx ; \
    adcxq   %rax, w0 ;          \
    adoxq   %rbx, w1 ;          \
    movq    w0, spoff(%rsp) ;   \
    MULPADD_M(w2, w1, 8(%rsi)) ;  \
    MULPADD_M(w3, w2, 16(%rsi)) ; \
    MULPADD_M(w4, w3, 24(%rsi)) ; \
    MULPADD_M(w5, w4, 32(%rsi)) ; \
    MULPADD_M(w6, w5, 40(%rsi)) ; \
    MULPADD_M(w7, w6, 48(%rsi)) ; \
    mulxq   56(%rsi), %rax, w0 ;  \
    adcxq   %rax, w7 ;          \
    adoxq   %rbp, w0 ;          \
    adcq    %rbp, w0

/*
 * Fold upper half (%rbp, %r15..%r8) representing H * 2^512 with lower half 0(%rsp)..56(%rsp)
 * modulo 2^521 - 1. Requires %rbp < 2^60. Jumps to numeric label 1f on the cold wrap path.
 * Written as preprocessor macros so Darwin's Mach-O assembler does not expand $0/$9 in .macro.
 */
#define REDUCE_P521           \
    movq    %r8, %rax ;       \
    andl    $0x1ff, %eax ;    \
    shrdq   $9, %r9, %r8 ;    \
    shrdq   $9, %r10, %r9 ;   \
    shrdq   $9, %r11, %r10 ;  \
    shrdq   $9, %r12, %r11 ;  \
    shrdq   $9, %r13, %r12 ;  \
    shrdq   $9, %r14, %r13 ;  \
    shrdq   $9, %r15, %r14 ;  \
    shrdq   $9, %rbp, %r15 ;  \
    shrq    $9, %rbp ;        \
    addq    %rax, %rbp ;      \
    addq    0(%rsp), %r8 ;    \
    adcq    8(%rsp), %r9 ;    \
    adcq    16(%rsp), %r10 ;  \
    adcq    24(%rsp), %r11 ;  \
    adcq    32(%rsp), %r12 ;  \
    adcq    40(%rsp), %r13 ;  \
    adcq    48(%rsp), %r14 ;  \
    adcq    56(%rsp), %r15 ;  \
    adcq    $0, %rbp ;        \
    movq    %rbp, %rax ;      \
    shrq    $9, %rax ;        \
    andl    $0x1ff, %ebp ;    \
    addq    %rax, %r8 ;       \
    jc      1f ;              \
2:

/* Cold carry propagation when %r8 + (%rbp >> 9) overflows 64 bits (%r8 wrapped below 2^51). */
#define REDUCE_P521_COLD      \
1: ;                          \
    adcq    $0, %r9 ;         \
    adcq    $0, %r10 ;        \
    adcq    $0, %r11 ;        \
    adcq    $0, %r12 ;        \
    adcq    $0, %r13 ;        \
    adcq    $0, %r14 ;        \
    adcq    $0, %r15 ;        \
    adcq    $0, %rbp ;        \
    movq    %rbp, %rax ;      \
    shrq    $9, %rax ;        \
    andl    $0x1ff, %ebp ;    \
    addq    %rax, %r8 ;       \
    jmp     2b

#define STORE_9(dst)           \
    movq    %r8, 0(dst) ;      \
    movq    %r9, 8(dst) ;      \
    movq    %r10, 16(dst) ;    \
    movq    %r11, 24(dst) ;    \
    movq    %r12, 32(dst) ;    \
    movq    %r13, 40(dst) ;    \
    movq    %r14, 48(dst) ;    \
    movq    %r15, 56(dst) ;    \
    movq    %rbp, 64(dst)

/* void p521_x86_mul(uint64_t r[9], const uint64_t x[9], const uint64_t y[9]) */
.globl P521_SYM(p521_x86_mul)
P521_FUNC_META(p521_x86_mul)
.p2align 4
P521_SYM(p521_x86_mul):
    .cfi_startproc
    P521_ENDBR
    pushq   %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    pushq   %rbx
    .cfi_def_cfa_offset 24
    .cfi_offset %rbx, -24
    pushq   %r12
    .cfi_def_cfa_offset 32
    .cfi_offset %r12, -32
    pushq   %r13
    .cfi_def_cfa_offset 40
    .cfi_offset %r13, -40
    pushq   %r14
    .cfi_def_cfa_offset 48
    .cfi_offset %r14, -48
    pushq   %r15
    .cfi_def_cfa_offset 56
    .cfi_offset %r15, -56
    subq    $72, %rsp
    .cfi_def_cfa_offset 128

    movq    %rdx, %rcx

    /* Row 0: y[0] * x[0..7]. */
    xorl    %ebp, %ebp
    movq    0(%rcx), %rdx
    mulxq   0(%rsi), %r8, %r9
    movq    %r8, 0(%rsp)
    mulxq   8(%rsi), %rbx, %r10
    adcq    %rbx, %r9
    mulxq   16(%rsi), %rbx, %r11
    adcq    %rbx, %r10
    mulxq   24(%rsi), %rbx, %r12
    adcq    %rbx, %r11
    mulxq   32(%rsi), %rbx, %r13
    adcq    %rbx, %r12
    mulxq   40(%rsi), %rbx, %r14
    adcq    %rbx, %r13
    mulxq   48(%rsi), %rbx, %r15
    adcq    %rbx, %r14
    mulxq   56(%rsi), %rbx, %r8
    adcq    %rbx, %r15
    adcq    %rbp, %r8

    /* Rows 1..7 with rotating accumulator window. */
    MUL_ROW(8,  8,  %r9,  %r10, %r11, %r12, %r13, %r14, %r15, %r8)
    MUL_ROW(16, 16, %r10, %r11, %r12, %r13, %r14, %r15, %r8,  %r9)
    MUL_ROW(24, 24, %r11, %r12, %r13, %r14, %r15, %r8,  %r9,  %r10)
    MUL_ROW(32, 32, %r12, %r13, %r14, %r15, %r8,  %r9,  %r10, %r11)
    MUL_ROW(40, 40, %r13, %r14, %r15, %r8,  %r9,  %r10, %r11, %r12)
    MUL_ROW(48, 48, %r14, %r15, %r8,  %r9,  %r10, %r11, %r12, %r13)
    MUL_ROW(56, 56, %r15, %r8,  %r9,  %r10, %r11, %r12, %r13, %r14)

    /* Top limb cross-terms: x[8] * y[0..7]. */
    movq    64(%rsi), %rdx
    xorl    %ebp, %ebp
    MULPADD_M(%r9,  %r8,  0(%rcx))
    MULPADD_M(%r10, %r9,  8(%rcx))
    MULPADD_M(%r11, %r10, 16(%rcx))
    MULPADD_M(%r12, %r11, 24(%rcx))
    MULPADD_M(%r13, %r12, 32(%rcx))
    MULPADD_M(%r14, %r13, 40(%rcx))
    MULPADD_M(%r15, %r14, 48(%rcx))
    mulxq   56(%rcx), %rax, %rbx
    adcxq   %rax, %r15
    adoxq   %rbp, %rbx
    adcq    %rbx, %rbp

    /* Top limb cross-terms and corner: y[8] * x[0..8]. */
    movq    64(%rcx), %rdx
    xorl    %eax, %eax
    MULPADD_M(%r9,  %r8,  0(%rsi))
    MULPADD_M(%r10, %r9,  8(%rsi))
    MULPADD_M(%r11, %r10, 16(%rsi))
    MULPADD_M(%r12, %r11, 24(%rsi))
    MULPADD_M(%r13, %r12, 32(%rsi))
    MULPADD_M(%r14, %r13, 40(%rsi))
    MULPADD_M(%r15, %r14, 48(%rsi))
    mulxq   56(%rsi), %rax, %rbx
    adcxq   %rax, %r15
    adoxq   %rbx, %rbp
    mulxq   64(%rsi), %rax, %rbx
    adcq    %rax, %rbp

    REDUCE_P521
    STORE_9(%rdi)

    .cfi_remember_state
    addq    $72, %rsp
    .cfi_def_cfa_offset 56
    popq    %r15
    .cfi_def_cfa_offset 48
    popq    %r14
    .cfi_def_cfa_offset 40
    popq    %r13
    .cfi_def_cfa_offset 32
    popq    %r12
    .cfi_def_cfa_offset 24
    popq    %rbx
    .cfi_def_cfa_offset 16
    popq    %rbp
    .cfi_def_cfa_offset 8
    ret

    .cfi_restore_state
    REDUCE_P521_COLD
    .cfi_endproc
P521_FUNC_SIZE(p521_x86_mul)

/*
 * Core squaring body: reads 9 limbs from (%rsi), writes reduced 9 limbs to %r8..%r15,%rbp.
 * Uses 0(%rsp)..56(%rsp) as scratch and clobbers %rax, %rcx, %rdx.
 * Requires x[8] <= 0xffff: 2*x[8] < 2^17 (addq clears CF and OF), x[8]^2 < 2^32,
 * final pre-rotate %rbp < 2^32, pre-fold %rbp < 2^24 << 2^60.
 */
#define SQR_BODY_P521             \
    xorl    %ebp, %ebp ;          \
    movq    0(%rsi), %rdx ;       \
    mulxq   8(%rsi), %r9, %rax ;  \
    movq    %r9, 8(%rsp) ;        \
    mulxq   16(%rsi), %r10, %rcx ; \
    adcxq   %rax, %r10 ;          \
    movq    %r10, 16(%rsp) ;      \
    mulxq   24(%rsi), %r11, %rax ; \
    adcxq   %rcx, %r11 ;          \
    mulxq   32(%rsi), %r12, %rcx ; \
    adcxq   %rax, %r12 ;          \
    mulxq   40(%rsi), %r13, %rax ; \
    adcxq   %rcx, %r13 ;          \
    mulxq   48(%rsi), %r14, %rcx ; \
    adcxq   %rax, %r14 ;          \
    mulxq   56(%rsi), %r15, %r8 ; \
    adcxq   %rcx, %r15 ;          \
    adcxq   %rbp, %r8 ;           \
    xorl    %ebp, %ebp ;          \
    movq    8(%rsi), %rdx ;       \
    SQRPADD(%r12, %r11, 16(%rsi)) ; \
    movq    %r11, 24(%rsp) ;      \
    SQRPADD(%r13, %r12, 24(%rsi)) ; \
    movq    %r12, 32(%rsp) ;      \
    SQRPADD(%r14, %r13, 32(%rsi)) ; \
    SQRPADD(%r15, %r14, 40(%rsi)) ; \
    SQRPADD(%r8,  %r15, 48(%rsi)) ; \
    SQRPADE(%r9,  %r8,  56(%rsi)) ; \
    movq    32(%rsi), %rdx ;      \
    SQRPADE(%r10, %r9,  40(%rsi)) ; \
    adcxq   %rbp, %r10 ;          \
    xorl    %ebp, %ebp ;          \
    movq    16(%rsi), %rdx ;      \
    SQRPADD(%r14, %r13, 24(%rsi)) ; \
    movq    %r13, 40(%rsp) ;      \
    SQRPADD(%r15, %r14, 32(%rsi)) ; \
    movq    %r14, 48(%rsp) ;      \
    SQRPADD(%r8,  %r15, 40(%rsi)) ; \
    SQRPADD(%r9,  %r8,  48(%rsi)) ; \
    SQRPADD(%r10, %r9,  56(%rsi)) ; \
    movq    48(%rsi), %rdx ;      \
    SQRPADE(%r11, %r10, 32(%rsi)) ; \
    SQRPADE(%r12, %r11, 40(%rsi)) ; \
    adcxq   %rbp, %r12 ;          \
    xorl    %ebp, %ebp ;          \
    movq    24(%rsi), %rdx ;      \
    SQRPADD(%r8,  %r15, 32(%rsi)) ; \
    movq    %r15, 56(%rsp) ;      \
    SQRPADD(%r9,  %r8,  40(%rsi)) ; \
    SQRPADD(%r10, %r9,  48(%rsi)) ; \
    SQRPADD(%r11, %r10, 56(%rsi)) ; \
    movq    56(%rsi), %rdx ;      \
    SQRPADD(%r12, %r11, 32(%rsi)) ; \
    SQRPADE(%r13, %r12, 40(%rsi)) ; \
    SQRPADE(%r14, %r13, 48(%rsi)) ; \
    adcxq   %rbp, %r14 ;          \
    xorl    %ebp, %ebp ;          \
    movq    0(%rsi), %rdx ;       \
    mulxq   %rdx, %rax, %rcx ;    \
    movq    %rax, 0(%rsp) ;       \
    movq    8(%rsp), %rax ;       \
    adcxq   %rax, %rax ;          \
    adoxq   %rcx, %rax ;          \
    movq    %rax, 8(%rsp) ;       \
    movq    16(%rsp), %rax ;      \
    movq    8(%rsi), %rdx ;       \
    mulxq   %rdx, %rdx, %rcx ;    \
    adcxq   %rax, %rax ;          \
    adoxq   %rdx, %rax ;          \
    movq    %rax, 16(%rsp) ;      \
    movq    24(%rsp), %rax ;      \
    adcxq   %rax, %rax ;          \
    adoxq   %rcx, %rax ;          \
    movq    %rax, 24(%rsp) ;      \
    movq    32(%rsp), %rax ;      \
    movq    16(%rsi), %rdx ;      \
    mulxq   %rdx, %rdx, %rcx ;    \
    adcxq   %rax, %rax ;          \
    adoxq   %rdx, %rax ;          \
    movq    %rax, 32(%rsp) ;      \
    movq    40(%rsp), %rax ;      \
    adcxq   %rax, %rax ;          \
    adoxq   %rcx, %rax ;          \
    movq    %rax, 40(%rsp) ;      \
    movq    48(%rsp), %rax ;      \
    movq    24(%rsi), %rdx ;      \
    mulxq   %rdx, %rdx, %rcx ;    \
    adcxq   %rax, %rax ;          \
    adoxq   %rdx, %rax ;          \
    movq    %rax, 48(%rsp) ;      \
    movq    56(%rsp), %rax ;      \
    adcxq   %rax, %rax ;          \
    adoxq   %rcx, %rax ;          \
    movq    %rax, 56(%rsp) ;      \
    movq    32(%rsi), %rdx ;      \
    mulxq   %rdx, %rdx, %rcx ;    \
    adcxq   %r8, %r8 ;            \
    adoxq   %rdx, %r8 ;           \
    adcxq   %r9, %r9 ;            \
    adoxq   %rcx, %r9 ;           \
    movq    40(%rsi), %rdx ;      \
    mulxq   %rdx, %rdx, %rcx ;    \
    adcxq   %r10, %r10 ;          \
    adoxq   %rdx, %r10 ;          \
    adcxq   %r11, %r11 ;          \
    adoxq   %rcx, %r11 ;          \
    movq    48(%rsi), %rdx ;      \
    mulxq   %rdx, %rdx, %rcx ;    \
    adcxq   %r12, %r12 ;          \
    adoxq   %rdx, %r12 ;          \
    adcxq   %r13, %r13 ;          \
    adoxq   %rcx, %r13 ;          \
    movq    56(%rsi), %rdx ;      \
    mulxq   %rdx, %rdx, %r15 ;    \
    adcxq   %r14, %r14 ;          \
    adoxq   %rdx, %r14 ;          \
    adcxq   %rbp, %r15 ;          \
    adoxq   %rbp, %r15 ;          \
    movq    64(%rsi), %rdx ;      \
    movq    %rdx, %rbp ;          \
    imulq   %rbp, %rbp ;          \
    addq    %rdx, %rdx ;          \
    SQRPADD(%r9,  %r8,  0(%rsi)) ;  \
    SQRPADD(%r10, %r9,  8(%rsi)) ;  \
    SQRPADD(%r11, %r10, 16(%rsi)) ; \
    SQRPADD(%r12, %r11, 24(%rsi)) ; \
    SQRPADD(%r13, %r12, 32(%rsi)) ; \
    SQRPADD(%r14, %r13, 40(%rsi)) ; \
    SQRPADD(%r15, %r14, 48(%rsi)) ; \
    mulxq   56(%rsi), %rax, %rcx ;  \
    adcxq   %rax, %r15 ;          \
    adoxq   %rcx, %rbp ;          \
    adcq    $0, %rbp ;            \
    REDUCE_P521

/* void p521_x86_sqr(uint64_t r[9], const uint64_t x[9]) */
.globl P521_SYM(p521_x86_sqr)
P521_FUNC_META(p521_x86_sqr)
.p2align 4
P521_SYM(p521_x86_sqr):
    .cfi_startproc
    P521_ENDBR
    pushq   %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    pushq   %r12
    .cfi_def_cfa_offset 24
    .cfi_offset %r12, -24
    pushq   %r13
    .cfi_def_cfa_offset 32
    .cfi_offset %r13, -32
    pushq   %r14
    .cfi_def_cfa_offset 40
    .cfi_offset %r14, -40
    pushq   %r15
    .cfi_def_cfa_offset 48
    .cfi_offset %r15, -48
    subq    $64, %rsp
    .cfi_def_cfa_offset 112

    SQR_BODY_P521
    STORE_9(%rdi)

    .cfi_remember_state
    addq    $64, %rsp
    .cfi_def_cfa_offset 48
    popq    %r15
    .cfi_def_cfa_offset 40
    popq    %r14
    .cfi_def_cfa_offset 32
    popq    %r13
    .cfi_def_cfa_offset 24
    popq    %r12
    .cfi_def_cfa_offset 16
    popq    %rbp
    .cfi_def_cfa_offset 8
    ret

    .cfi_restore_state
    REDUCE_P521_COLD
    .cfi_endproc
P521_FUNC_SIZE(p521_x86_sqr)

/* void p521_x86_sqrn(uint64_t r[9], const uint64_t x[9], int n)  (n >= 1) */
.globl P521_SYM(p521_x86_sqrn)
P521_FUNC_META(p521_x86_sqrn)
.p2align 4
P521_SYM(p521_x86_sqrn):
    .cfi_startproc
    P521_ENDBR
    pushq   %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    pushq   %rbx
    .cfi_def_cfa_offset 24
    .cfi_offset %rbx, -24
    pushq   %r12
    .cfi_def_cfa_offset 32
    .cfi_offset %r12, -32
    pushq   %r13
    .cfi_def_cfa_offset 40
    .cfi_offset %r13, -40
    pushq   %r14
    .cfi_def_cfa_offset 48
    .cfi_offset %r14, -48
    pushq   %r15
    .cfi_def_cfa_offset 56
    .cfi_offset %r15, -56
    subq    $136, %rsp
    .cfi_def_cfa_offset 192

    movl    %edx, %ebx
    leaq    64(%rsp), %rax
    movq    0(%rsi), %r8
    movq    8(%rsi), %r9
    movq    16(%rsi), %r10
    movq    24(%rsi), %r11
    movq    32(%rsi), %r12
    movq    40(%rsi), %r13
    movq    48(%rsi), %r14
    movq    56(%rsi), %r15
    movq    64(%rsi), %rbp
    movq    %rax, %rsi
    .p2align 4
3:
    STORE_9(%rsi)
    SQR_BODY_P521
    decl    %ebx
    jnz     3b

    STORE_9(%rdi)

    .cfi_remember_state
    addq    $136, %rsp
    .cfi_def_cfa_offset 56
    popq    %r15
    .cfi_def_cfa_offset 48
    popq    %r14
    .cfi_def_cfa_offset 40
    popq    %r13
    .cfi_def_cfa_offset 32
    popq    %r12
    .cfi_def_cfa_offset 24
    popq    %rbx
    .cfi_def_cfa_offset 16
    popq    %rbp
    .cfi_def_cfa_offset 8
    ret

    .cfi_restore_state
    REDUCE_P521_COLD
    .cfi_endproc
P521_FUNC_SIZE(p521_x86_sqrn)

#if defined(__linux__) && defined(__ELF__)
.section .note.GNU-stack,"",@progbits
#endif
