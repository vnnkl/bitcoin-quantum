/*
 * p384_pool_bench: compare repeated single-vector verification against pools of
 * 64, 1,024, and 4,096 distinct random valid signatures for both tools/p384/fast
 * and libsecp256k1 BIP-340 (x-only parse + verify) in the same process.
 *
 * Follows tools/secp/schnorr_pool_bench.c: smaller pools are prefixes of the
 * largest pool, entry 0 is the fixed benchmark vector, each round runs one batch
 * of each series in rotating order, and cursors carry over across rounds.
 *
 * Usage: p384_pool_bench <rounds>   (1..100001)
 */
#define _GNU_SOURCE 1
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "p384_fast.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_ROUNDS 100001
#define BATCH 16
#define N_POOLS 4
#define N_OPS 4
#define N_SERIES (N_POOLS * N_OPS)

static const size_t POOL_SIZE[N_POOLS] = {1, 64, 1024, 4096};
enum { OP_BIP340, OP_P384_FULL, OP_P384_CORE, OP_P384_PARSE };
static const char *const OP_NAME[N_OPS] = {
    "bip340_checksig", "p384_checksig", "p384_core", "p384_parse"
};

typedef struct {
    unsigned char pk[32];
    unsigned char msg[32];
    unsigned char sig[64];
} secp_tuple;

typedef struct {
    p384_ge pub;
    unsigned char pub_comp[P384_COMPRESSED_BYTES];
    unsigned char rx[P384_FIELD_BYTES];
    unsigned char s[P384_FIELD_BYTES];
    unsigned char e[P384_FIELD_BYTES];
} p384_tuple;

static volatile uint64_t g_sink;

static void die(const char *what) {
    fprintf(stderr, "p384_pool_bench: %s\n", what);
    exit(1);
}

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec * 1e-3;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* Fixed-seed xorshift64*, matching tools/secp/schnorr_pool_bench.c. */
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static void rng_bytes(unsigned char *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        rng_state ^= rng_state >> 12;
        rng_state ^= rng_state << 25;
        rng_state ^= rng_state >> 27;
        out[i] = (unsigned char)((rng_state * 0x2545f4914f6cdd1dULL) >> 56);
    }
}

static void make_secp_tuple(const secp256k1_context *ctx, secp_tuple *t, int fixed) {
    unsigned char seckey[32];
    secp256k1_keypair kp;
    secp256k1_xonly_pubkey xpk;
    if (fixed) {
        for (int i = 0; i < 32; ++i) {
            t->msg[i] = (unsigned char)(i * 7 + 1);
            seckey[i] = (unsigned char)(i + 1);
        }
    } else {
        rng_bytes(t->msg, 32);
        do {
            rng_bytes(seckey, 32);
        } while (!secp256k1_ec_seckey_verify(ctx, seckey));
    }
    if (!secp256k1_keypair_create(ctx, &kp, seckey) ||
        !secp256k1_keypair_xonly_pub(ctx, &xpk, NULL, &kp) ||
        !secp256k1_xonly_pubkey_serialize(ctx, t->pk, &xpk) ||
        !secp256k1_schnorrsig_sign32(ctx, t->sig, t->msg, &kp, NULL))
        die("secp256k1 tuple setup failed");
}

static void rand_scalar_p384(BIGNUM *out, const BIGNUM *order, BN_CTX *ctx, int fixed_mul, int fixed_add) {
    unsigned char buf[P384_FIELD_BYTES];
    if (fixed_mul > 0) {
        for (int i = 0; i < P384_FIELD_BYTES; ++i)
            buf[i] = (unsigned char)(i * fixed_mul + fixed_add);
        if (!BN_bin2bn(buf, P384_FIELD_BYTES, out) || !BN_nnmod(out, out, order, ctx) || BN_is_zero(out))
            die("fixed scalar setup failed");
        return;
    }
    do {
        rng_bytes(buf, P384_FIELD_BYTES);
        if (!BN_bin2bn(buf, P384_FIELD_BYTES, out))
            die("BN_bin2bn failed");
    } while (BN_is_zero(out) || BN_cmp(out, order) >= 0);
}

static void make_p384_pool(p384_tuple *pool, size_t count) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp384r1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *order = BN_new(), *d = BN_new(), *k = BN_new(), *e = BN_new();
    BIGNUM *s = BN_new(), *rx = BN_new(), *ry = BN_new();
    EC_POINT *pub = EC_POINT_new(group), *r = EC_POINT_new(group);
    if (!group || !ctx || !order || !EC_GROUP_get_order(group, order, ctx) || !pub || !r)
        die("OpenSSL init failed");
    EC_GROUP_precompute_mult(group, ctx);

    for (size_t i = 0; i < count; ++i) {
        if (i == 0) {
            rand_scalar_p384(d, order, ctx, 13, 7);
            rand_scalar_p384(k, order, ctx, 29, 3);
            rand_scalar_p384(e, order, ctx, 31, 17);
        } else {
            rand_scalar_p384(d, order, ctx, 0, 0);
            rand_scalar_p384(k, order, ctx, 0, 0);
            rand_scalar_p384(e, order, ctx, 0, 0);
        }
        if (!EC_POINT_mul(group, pub, d, NULL, NULL, ctx) ||
            EC_POINT_point2oct(group, pub, POINT_CONVERSION_COMPRESSED,
                               pool[i].pub_comp, P384_COMPRESSED_BYTES, ctx) != P384_COMPRESSED_BYTES ||
            !EC_POINT_mul(group, r, k, NULL, NULL, ctx) ||
            !EC_POINT_get_affine_coordinates(group, r, rx, ry, ctx))
            die("P-384 tuple generation failed");
        if (BN_is_odd(ry) && !BN_sub(k, order, k))
            die("nonce negate failed");
        if (!BN_mod_mul(s, e, d, order, ctx) || !BN_mod_add(s, s, k, order, ctx) ||
            BN_bn2binpad(rx, pool[i].rx, P384_FIELD_BYTES) != P384_FIELD_BYTES ||
            BN_bn2binpad(s, pool[i].s, P384_FIELD_BYTES) != P384_FIELD_BYTES ||
            BN_bn2binpad(e, pool[i].e, P384_FIELD_BYTES) != P384_FIELD_BYTES)
            die("P-384 tuple serialization failed");
        if (!p384_parse_compressed(&pool[i].pub, pool[i].pub_comp))
            die("P-384 pubkey parse failed");
    }

    EC_POINT_free(pub); EC_POINT_free(r);
    BN_free(order); BN_free(d); BN_free(k); BN_free(e); BN_free(s); BN_free(rx); BN_free(ry);
    BN_CTX_free(ctx); EC_GROUP_free(group);
}

static double sample(const secp256k1_context *ctx, const secp_tuple *sp,
                     const p384_tuple *pp, size_t size, size_t *pos, int op) {
    int ok = 0;
    size_t p = *pos;
    p384_ge tmp;
    double t0 = now_us();
    for (int i = 0; i < BATCH; ++i) {
        switch (op) {
        case OP_BIP340: {
            secp256k1_xonly_pubkey xpk;
            ok += secp256k1_xonly_pubkey_parse(ctx, &xpk, sp[p].pk) &&
                  secp256k1_schnorrsig_verify(ctx, sp[p].sig, sp[p].msg, 32, &xpk);
            break;
        }
        case OP_P384_FULL:
            ok += p384_schnorr_verify_compressed(pp[p].pub_comp, pp[p].rx, pp[p].s, pp[p].e);
            break;
        case OP_P384_CORE:
            ok += p384_schnorr_core_verify(&pp[p].pub, pp[p].rx, pp[p].s, pp[p].e);
            break;
        default:
            ok += p384_parse_compressed(&tmp, pp[p].pub_comp);
            g_sink ^= tmp.x.v[0] ^ tmp.y.v[0];
            break;
        }
        p = (p + 1 == size) ? 0 : (p + 1);
    }
    double dt = (now_us() - t0) / BATCH;
    *pos = p;
    return ok == BATCH ? dt : -1.0;
}

int main(int argc, char **argv) {
    char *end;
    long rounds = argc == 2 ? strtol(argv[1], &end, 10) : 1001;
    if (argc > 2 || (argc == 2 && *end != '\0') || rounds < 1 || rounds > MAX_ROUNDS) {
        fprintf(stderr, "usage: %s [rounds 1..%d]\n", argv[0], MAX_ROUNDS);
        return 64;
    }

    p384_fast_init();
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    size_t largest = POOL_SIZE[N_POOLS - 1];
    secp_tuple *sp = malloc(sizeof(secp_tuple) * largest);
    p384_tuple *pp = malloc(sizeof(p384_tuple) * largest);
    double *samples = malloc(sizeof(double) * N_SERIES * (size_t)rounds);
    size_t pos[N_SERIES] = {0};
    if (!ctx || !sp || !pp || !samples)
        die("allocation failed");

    for (size_t i = 0; i < largest; ++i)
        make_secp_tuple(ctx, &sp[i], i == 0);
    make_p384_pool(pp, largest);

    /* Sanity check endpoints and tampered signatures. */
    p384_tuple bad = pp[largest - 1];
    bad.s[P384_FIELD_BYTES - 1] ^= 1;
    if (!p384_schnorr_verify_compressed(pp[0].pub_comp, pp[0].rx, pp[0].s, pp[0].e) ||
        !p384_schnorr_verify_compressed(pp[largest - 1].pub_comp, pp[largest - 1].rx,
                                        pp[largest - 1].s, pp[largest - 1].e) ||
        p384_schnorr_verify_compressed(bad.pub_comp, bad.rx, bad.s, bad.e))
        die("P-384 sanity check failed");

    for (int k = 0; k < N_SERIES; ++k) {
        size_t sz = POOL_SIZE[k % N_POOLS];
        for (size_t done = 0; done < sz; done += BATCH)
            if (sample(ctx, sp, pp, sz, &pos[k], k / N_POOLS) < 0)
                die("warm-up failed");
    }
    for (long r = 0; r < rounds; ++r) {
        for (int j = 0; j < N_SERIES; ++j) {
            int k = (int)((r + j) % N_SERIES);
            double t = sample(ctx, sp, pp, POOL_SIZE[k % N_POOLS], &pos[k], k / N_POOLS);
            if (t < 0)
                die("verify failed during timing");
            samples[k * rounds + r] = t;
        }
    }

    double med[N_OPS][N_POOLS];
    double lo[N_OPS][N_POOLS];
    for (int op = 0; op < N_OPS; ++op) {
        for (int pi = 0; pi < N_POOLS; ++pi) {
            double *s = samples + (op * N_POOLS + pi) * rounds;
            qsort(s, (size_t)rounds, sizeof(double), cmp_double);
            med[op][pi] = s[rounds / 2];
            lo[op][pi] = s[0];
        }
    }

#ifdef P384_FAST_PORTABLE
    printf("impl fast-portable (%s)\n", p384_fast_version());
#else
    printf("impl fast (%s)\n", p384_fast_version());
#endif
    printf("rounds %ld batch %d\n", rounds, BATCH);
    for (int op = 0; op < N_OPS; ++op) {
        for (int pi = 0; pi < N_POOLS; ++pi) {
            printf("op %-16s pool %4zu median_us %6.3f min_us %6.3f vs_fixed %.4f\n",
                   OP_NAME[op], POOL_SIZE[pi], med[op][pi], lo[op][pi], med[op][pi] / med[op][0]);
        }
    }
    for (int pi = 0; pi < N_POOLS; ++pi) {
        double fair_full = 50.0 * med[OP_P384_FULL][pi] / med[OP_BIP340][pi];
        double fair_sum = 50.0 * (med[OP_P384_CORE][pi] + med[OP_P384_PARSE][pi]) / med[OP_BIP340][pi];
        printf("pool %4zu fair_checksig %.2f fair_core_plus_parse %.2f\n",
               POOL_SIZE[pi], fair_full, fair_sum);
    }

    free(samples);
    free(pp);
    free(sp);
    secp256k1_context_destroy(ctx);
    return 0;
}
