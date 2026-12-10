/*
 * schnorr_pool_bench: does timing one fixed BIP-340 signature in a loop flatter libsecp256k1?
 *
 * Every bench in this repo divides by the time of secp256k1_xonly_pubkey_parse +
 * secp256k1_schnorrsig_verify on one fixed (key, message, signature). libsecp256k1's verification
 * uses a precomputed table of about 1 MiB for G; one fixed signature touches the same few table
 * entries on every call, a block of different signatures does not. This tool times the same check
 * while cycling through pools of 1, 64, 1024 and 16384 different (key, message, signature) tuples.
 * If the per-call time grows with the pool, the fixed-vector baseline is too fast and every fair
 * cost (50 x t / t_schnorr) in the repo is too high by that factor.
 *
 * Two operations per pool: `checksig` is x-only key parse + verify (the baseline of tools/p521,
 * tools/iso and the ground kit's checksig_weight), `verify` is the verify alone on a parsed key (the
 * prototype's baseline in tools/pq_verify_bench.cpp).
 *
 * Each round runs one batch of BATCH checks per pool size and operation, in an order that rotates per
 * round. The position in each pool carries over between rounds, so a pool is walked end to end.
 *
 * Usage: schnorr_pool_bench <rounds>   (1..100001)
 */
#define _GNU_SOURCE 1 /* clock_gettime and CLOCK_MONOTONIC_RAW under -std=c11 on glibc */
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_ROUNDS 100001
#define BATCH 64
#define N_POOLS 4
#define N_OPS 2
#define N_SERIES (N_POOLS * N_OPS)
static const size_t POOL_SIZE[N_POOLS] = {1, 64, 1024, 16384};
static const char *const OP_NAME[N_OPS] = {"checksig", "verify"};

typedef struct
{
  secp256k1_xonly_pubkey xpk; /* parsed key, for the verify-only operation */
  unsigned char pk[32];
  unsigned char msg[32];
  unsigned char sig[64];
} tuple;

static void die(const char *what)
{
  fprintf(stderr, "schnorr_pool_bench: %s\n", what);
  exit(1);
}

static double now_us(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
  return ts.tv_sec * 1e6 + ts.tv_nsec * 1e-3;
}

static int cmp_double(const void *a, const void *b)
{
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

/* xorshift64*: fixed seed, so every run times the same tuples. */
static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static void rng_bytes(unsigned char *out, size_t n)
{
  for (size_t i = 0; i < n; ++i)
  {
    rng_state ^= rng_state >> 12, rng_state ^= rng_state << 25, rng_state ^= rng_state >> 27;
    out[i] = (unsigned char)((rng_state * 0x2545f4914f6cdd1dULL) >> 56);
  }
}

/* Tuple 0 of every pool is the fixed vector of the other benches (tools/p521/p521_bench.c). */
static void make_tuple(const secp256k1_context *ctx, tuple *t, int fixed)
{
  unsigned char seckey[32];
  secp256k1_keypair kp;
  if (fixed)
    for (int i = 0; i < 32; ++i)
    {
      t->msg[i] = (unsigned char)(i * 7 + 1);
      seckey[i] = (unsigned char)(i + 1);
    }
  else
  {
    rng_bytes(t->msg, 32);
    do
      rng_bytes(seckey, 32);
    while (!secp256k1_ec_seckey_verify(ctx, seckey));
  }
  if (!secp256k1_keypair_create(ctx, &kp, seckey) || !secp256k1_keypair_xonly_pub(ctx, &t->xpk, NULL, &kp) ||
      !secp256k1_xonly_pubkey_serialize(ctx, t->pk, &t->xpk) ||
      !secp256k1_schnorrsig_sign32(ctx, t->sig, t->msg, &kp, NULL))
    die("tuple setup failed");
}

static int check(const secp256k1_context *ctx, const tuple *t, int op)
{
  secp256k1_xonly_pubkey xpk;
  if (op == 1)
    return secp256k1_schnorrsig_verify(ctx, t->sig, t->msg, 32, &t->xpk);
  return secp256k1_xonly_pubkey_parse(ctx, &xpk, t->pk) &&
         secp256k1_schnorrsig_verify(ctx, t->sig, t->msg, 32, &xpk);
}

/* One batch from this pool, continuing at *pos; per-call mean in us, negative if a check failed. */
static double sample(const secp256k1_context *ctx, const tuple *pool, size_t size, size_t *pos, int op)
{
  int ok = 0;
  size_t p = *pos;
  double t0 = now_us();
  for (int i = 0; i < BATCH; ++i)
  {
    ok += check(ctx, &pool[p], op);
    p = p + 1 == size ? 0 : p + 1;
  }
  double dt = (now_us() - t0) / BATCH;
  *pos = p;
  return ok == BATCH ? dt : -1.0;
}

int main(int argc, char **argv)
{
  char *end;
  long rounds = argc == 2 ? strtol(argv[1], &end, 10) : 0;
  if (argc != 2 || *end != '\0' || rounds < 1 || rounds > MAX_ROUNDS)
  {
    fprintf(stderr, "usage: %s <rounds 1..%d>\n", argv[0], MAX_ROUNDS);
    return 64;
  }
  secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  size_t largest = POOL_SIZE[N_POOLS - 1], pos[N_SERIES] = {0};
  tuple *pool = malloc(sizeof(tuple) * largest), bad;
  double *samples = malloc(sizeof(double) * N_SERIES * (size_t)rounds);
  if (!ctx || !pool || !samples)
    die("setup failed");
  for (size_t i = 0; i < largest; ++i) /* the smaller pools are prefixes of the largest */
    make_tuple(ctx, &pool[i], i == 0);
  bad = pool[largest - 1], bad.sig[10] ^= 1;
  for (int op = 0; op < N_OPS; ++op)
    if (!check(ctx, &pool[0], op) || !check(ctx, &pool[largest - 1], op) || check(ctx, &bad, op))
      die("sanity: valid/tampered check failed");

  /* Series k = op * N_POOLS + pool index. Warm-up: one pass over each pool, at least one batch. */
  for (int k = 0; k < N_SERIES; ++k)
    for (size_t done = 0; done < POOL_SIZE[k % N_POOLS] || done == 0; done += BATCH)
      if (sample(ctx, pool, POOL_SIZE[k % N_POOLS], &pos[k], k / N_POOLS) < 0)
        die("warm-up check failed");
  for (long r = 0; r < rounds; ++r)
    for (int j = 0; j < N_SERIES; ++j)
    {
      int k = (int)((r + j) % N_SERIES);
      double t = sample(ctx, pool, POOL_SIZE[k % N_POOLS], &pos[k], k / N_POOLS);
      if (t < 0)
        die("a check failed during timing");
      samples[k * rounds + r] = t;
    }

  double base = 0;
  printf("rounds %ld batch %d\n", rounds, BATCH);
  for (int k = 0; k < N_SERIES; ++k)
  {
    double *s = samples + k * rounds;
    qsort(s, (size_t)rounds, sizeof(double), cmp_double);
    if (k % N_POOLS == 0)
      base = s[rounds / 2];
    printf("op %s pool %zu median_us %.3f min_us %.3f vs_fixed %.4f\n", OP_NAME[k / N_POOLS],
           POOL_SIZE[k % N_POOLS], s[rounds / 2], s[0], s[rounds / 2] / base);
  }
  free(samples), free(pool);
  secp256k1_context_destroy(ctx);
  return 0;
}
