/*
 * secp384k1_bench: time callebtc/secp384k1 verification (a libsecp256k1 port to the 384-bit GLV curve
 * y^2 = x^3 + 10 over 2^384 - 25454517) next to BIP-340 Schnorr verification with libsecp256k1, in
 * the same process. Same method as tools/p521/p521_bench.c.
 *
 * Operations, each the per-call mean of one batch per round:
 *   schnorr_bip340            secp256k1_xonly_pubkey_parse + secp256k1_schnorrsig_verify (the baseline)
 *   secp384k1_schnorr_verify  secp384k1_schnorrsig_verify on a parsed x-only key, 32-byte message:
 *                             the full BIP-340-384 verify, challenge hash (SHA-384) included
 *   secp384k1_ecdsa_verify    secp384k1_ecdsa_verify on a parsed key and signature, 48-byte digest
 *   secp384k1_parse_xonly     secp384k1_xonly_pubkey_parse on a 48-byte key (decompression)
 *
 * Each round runs one batch of every operation, in an order that rotates per round. Before timing, a
 * valid signature must verify and a tampered one must fail for every operation.
 *
 * Usage: secp384k1_bench <rounds>   (1..100001)
 */
#define _GNU_SOURCE 1 /* clock_gettime and CLOCK_MONOTONIC_RAW under -std=c11 on glibc */
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <secp384k1.h>
#include <secp384k1_extrakeys.h>
#include <secp384k1_schnorrsig.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef SECP384K1_COMMIT
#define SECP384K1_COMMIT "unknown"
#endif

#define MAX_ROUNDS 100001
#define N_OPS 4

enum { OP_SCHNORR, OP_ECDSA, OP_S384, OP_PARSE };
static const char *const OP_NAMES[N_OPS] = {"schnorr_bip340", "secp384k1_ecdsa_verify", "secp384k1_schnorr_verify",
                                             "secp384k1_parse_xonly"};
static const int OP_BATCH[N_OPS] = {16, 8, 8, 8};

typedef struct
{
  secp256k1_context *ctx;
  unsigned char pk[32];
  unsigned char sig[64];
  unsigned char msg[32];
} secp_ref;

typedef struct
{
  secp384k1_context *ctx;
  secp384k1_pubkey pub;              /* parsed ECDSA key */
  secp384k1_ecdsa_signature ecdsa;   /* parsed ECDSA signature over dgst */
  unsigned char dgst[48];
  secp384k1_xonly_pubkey xpk;        /* parsed x-only key */
  unsigned char xpk_bytes[48];
  unsigned char sig[96];             /* BIP-340-384 signature over msg */
  unsigned char msg[32];
} k384_ref;

static void die(const char *what)
{
  fprintf(stderr, "secp384k1_bench: %s\n", what);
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

/* Same key, message and signature as tools/p521/p521_bench.c and the prototype's pq_verify_bench.cpp. */
static void secp_setup(secp_ref *s)
{
  unsigned char seckey[32];
  secp256k1_keypair kp;
  secp256k1_xonly_pubkey xpk;
  for (int i = 0; i < 32; ++i)
  {
    s->msg[i] = (unsigned char)(i * 7 + 1);
    seckey[i] = (unsigned char)(i + 1);
  }
  s->ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  if (!s->ctx || !secp256k1_keypair_create(s->ctx, &kp, seckey) ||
      !secp256k1_keypair_xonly_pub(s->ctx, &xpk, NULL, &kp) ||
      !secp256k1_xonly_pubkey_serialize(s->ctx, s->pk, &xpk) ||
      !secp256k1_schnorrsig_sign32(s->ctx, s->sig, s->msg, &kp, NULL))
    die("secp256k1 setup failed");
}

static int secp_verify(const secp_ref *s, const unsigned char *sig)
{
  secp256k1_xonly_pubkey xpk;
  return secp256k1_xonly_pubkey_parse(s->ctx, &xpk, s->pk) &&
         secp256k1_schnorrsig_verify(s->ctx, sig, s->msg, 32, &xpk);
}

static void k384_setup(k384_ref *k)
{
  unsigned char seckey[48];
  secp384k1_keypair kp;
  memset(k, 0, sizeof(*k));
  for (int i = 0; i < 48; ++i)
  {
    seckey[i] = (unsigned char)(i * 13 + 7);
    k->dgst[i] = (unsigned char)(i * 7 + 1);
  }
  for (int i = 0; i < 32; ++i)
    k->msg[i] = (unsigned char)(i * 7 + 1);
  k->ctx = secp384k1_context_create(SECP384K1_CONTEXT_NONE);
  if (!k->ctx || !secp384k1_ec_pubkey_create(k->ctx, &k->pub, seckey) ||
      !secp384k1_ecdsa_sign(k->ctx, &k->ecdsa, k->dgst, seckey, NULL, NULL) ||
      !secp384k1_keypair_create(k->ctx, &kp, seckey) ||
      !secp384k1_keypair_xonly_pub(k->ctx, &k->xpk, NULL, &kp) ||
      !secp384k1_xonly_pubkey_serialize(k->ctx, k->xpk_bytes, &k->xpk) ||
      !secp384k1_schnorrsig_sign_custom(k->ctx, k->sig, k->msg, 32, &kp, NULL))
    die("secp384k1 setup failed");
}

static int k384_ecdsa(const k384_ref *k, const unsigned char *dgst)
{
  return secp384k1_ecdsa_verify(k->ctx, &k->ecdsa, dgst, &k->pub);
}

static int k384_schnorr(const k384_ref *k, const unsigned char *sig)
{
  return secp384k1_schnorrsig_verify(k->ctx, sig, k->msg, 32, &k->xpk);
}

static int k384_parse(const k384_ref *k, const unsigned char *bytes)
{
  secp384k1_xonly_pubkey xpk;
  return secp384k1_xonly_pubkey_parse(k->ctx, &xpk, bytes);
}

/* Run one batch of op; return per-call mean in us, or a negative value if any call failed. */
static double sample(int op, const secp_ref *sr, const k384_ref *k)
{
  int ok = 0, n = OP_BATCH[op];
  double t0 = now_us();
  for (int i = 0; i < n; ++i)
  {
    switch (op)
    {
    case OP_SCHNORR: ok += secp_verify(sr, sr->sig); break;
    case OP_ECDSA: ok += k384_ecdsa(k, k->dgst); break;
    case OP_S384: ok += k384_schnorr(k, k->sig); break;
    default: ok += k384_parse(k, k->xpk_bytes); break;
    }
  }
  double dt = (now_us() - t0) / n;
  return ok == n ? dt : -1.0;
}

static void sanity(const secp_ref *sr, const k384_ref *k)
{
  unsigned char bad64[64], bad48[48], bad96[96], badpk[48];
  memcpy(bad64, sr->sig, 64), bad64[10] ^= 1;
  memcpy(bad48, k->dgst, 48), bad48[0] ^= 1;
  memcpy(bad96, k->sig, 96), bad96[95] ^= 1;
  memset(badpk, 0xff, sizeof(badpk)); /* x >= p: not a field element */
  if (!secp_verify(sr, sr->sig) || secp_verify(sr, bad64))
    die("sanity: secp256k1 Schnorr valid/tampered check failed");
  if (!k384_ecdsa(k, k->dgst) || k384_ecdsa(k, bad48))
    die("sanity: secp384k1 ECDSA valid/tampered check failed");
  if (!k384_schnorr(k, k->sig) || k384_schnorr(k, bad96))
    die("sanity: secp384k1 Schnorr valid/tampered check failed");
  if (!k384_parse(k, k->xpk_bytes) || k384_parse(k, badpk))
    die("sanity: secp384k1 x-only parse valid/invalid check failed");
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
  secp_ref sr;
  k384_ref k;
  secp_setup(&sr);
  k384_setup(&k);
  sanity(&sr, &k);

  double *samples = malloc(sizeof(double) * N_OPS * (size_t)rounds);
  if (!samples)
    die("out of memory");
  for (int op = 0; op < N_OPS; ++op) /* warm-up */
    if (sample(op, &sr, &k) < 0)
      die("warm-up verify failed");
  for (long r = 0; r < rounds; ++r)
    for (int j = 0; j < N_OPS; ++j)
    {
      int op = (int)((r + j) % N_OPS);
      double t = sample(op, &sr, &k);
      if (t < 0)
        die("a verify failed during timing");
      samples[op * rounds + r] = t;
    }

  printf("impl secp384k1\n");
  printf("version callebtc/secp384k1 %s\n", SECP384K1_COMMIT);
  printf("ec_method secp384k1\n");
  printf("rounds %ld\n", rounds);
  for (int op = 0; op < N_OPS; ++op)
  {
    double *s = samples + op * rounds;
    qsort(s, (size_t)rounds, sizeof(double), cmp_double);
    printf("op %s batch %d median_us %.3f min_us %.3f\n", OP_NAMES[op], OP_BATCH[op], s[rounds / 2], s[0]);
  }
  free(samples);
  return 0;
}
