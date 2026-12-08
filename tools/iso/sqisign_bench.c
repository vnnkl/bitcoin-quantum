/*
 * sqisign_bench: time SQIsign verification (the reference C implementation, NIST round-3 API) next to
 * BIP-340 Schnorr verification with libsecp256k1, in the same process.
 *
 * Operations, each the per-call mean of one batch per round:
 *   schnorr_bip340   secp256k1_xonly_pubkey_parse + secp256k1_schnorrsig_verify (the baseline)
 *   sqisign_verify   crypto_sign_verify on the encoded public key and signature, so key and
 *                    signature decoding are included. Cycles through N_SIGS signatures, one per
 *                    32-byte message, under one key.
 *
 * Each round runs one batch of each operation, in an order that alternates per round. Before timing,
 * every signature must verify and a tampered signature and a tampered message must fail; any failure
 * during timing also aborts. Also prints the median per signature, to show how much verification time
 * depends on the signature.
 *
 * Usage: sqisign_bench <rounds>   (1..100001)
 */
#define _GNU_SOURCE 1 /* clock_gettime and CLOCK_MONOTONIC_RAW under -std=c11 on glibc */
#include <api.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef ISO_IMPL
#define ISO_IMPL "unknown"
#endif

#define MAX_ROUNDS 100001
#define N_OPS 2
#define N_SIGS 8
#define MSG_BYTES 32

enum { OP_SCHNORR, OP_SQISIGN };
static const char *const OP_NAMES[N_OPS] = {"schnorr_bip340", "sqisign_verify"};
static const int OP_BATCH[N_OPS] = {16, 1};

typedef struct
{
  secp256k1_context *ctx;
  unsigned char pk[32];
  unsigned char sig[64];
  unsigned char msg[32];
} secp_ref;

typedef struct
{
  unsigned char pk[CRYPTO_PUBLICKEYBYTES];
  unsigned char sig[N_SIGS][CRYPTO_BYTES];
  unsigned char msg[N_SIGS][MSG_BYTES];
} iso_ref;

static void die(const char *what)
{
  fprintf(stderr, "sqisign_bench: %s\n", what);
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

/* Same key, message and signature as tools/p521/p521_bench.c. */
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

/* One fresh key (the library's own RNG), N_SIGS signatures over distinct messages. */
static void iso_setup(iso_ref *p)
{
  unsigned char sk[CRYPTO_SECRETKEYBYTES];
  if (crypto_sign_keypair(p->pk, sk) != 0)
    die("SQIsign keypair failed");
  for (int k = 0; k < N_SIGS; ++k)
  {
    unsigned long long siglen = 0;
    for (int i = 0; i < MSG_BYTES; ++i)
      p->msg[k][i] = (unsigned char)(i * 7 + 1 + k);
    if (crypto_sign_signature(p->sig[k], &siglen, p->msg[k], MSG_BYTES, sk) != 0 || siglen != CRYPTO_BYTES)
      die("SQIsign signing failed");
  }
  memset(sk, 0, sizeof(sk));
}

static int iso_verify(const iso_ref *p, const unsigned char *sig, const unsigned char *msg)
{
  return crypto_sign_verify(sig, CRYPTO_BYTES, msg, MSG_BYTES, p->pk) == 0;
}

/* Run one batch of op; return per-call mean in us, or a negative value if any call failed. */
static double sample(int op, int k, const secp_ref *sr, const iso_ref *p)
{
  int ok = 0, n = OP_BATCH[op];
  double t0 = now_us();
  for (int i = 0; i < n; ++i)
    ok += op == OP_SCHNORR ? secp_verify(sr, sr->sig) : iso_verify(p, p->sig[k], p->msg[k]);
  double dt = (now_us() - t0) / n;
  return ok == n ? dt : -1.0;
}

static void sanity(const secp_ref *sr, const iso_ref *p)
{
  unsigned char bad64[64], badsig[CRYPTO_BYTES], badmsg[MSG_BYTES];
  memcpy(bad64, sr->sig, 64), bad64[10] ^= 1;
  if (!secp_verify(sr, sr->sig) || secp_verify(sr, bad64))
    die("sanity: secp256k1 Schnorr valid/tampered check failed");
  for (int k = 0; k < N_SIGS; ++k)
  {
    memcpy(badsig, p->sig[k], CRYPTO_BYTES), badsig[CRYPTO_BYTES / 2] ^= 1;
    memcpy(badmsg, p->msg[k], MSG_BYTES), badmsg[0] ^= 1;
    if (!iso_verify(p, p->sig[k], p->msg[k]))
      die("sanity: a valid SQIsign signature failed");
    if (iso_verify(p, badsig, p->msg[k]) || iso_verify(p, p->sig[k], badmsg))
      die("sanity: a tampered SQIsign signature or message verified");
  }
}

static double median(double *v, long n)
{
  qsort(v, (size_t)n, sizeof(double), cmp_double);
  return v[n / 2];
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
  static secp_ref sr;
  static iso_ref p;
  secp_setup(&sr);
  iso_setup(&p);
  sanity(&sr, &p);

  double *samples = malloc(sizeof(double) * N_OPS * (size_t)rounds);
  double *per_sig = malloc(sizeof(double) * (size_t)rounds);
  if (!samples || !per_sig)
    die("out of memory");
  for (int op = 0; op < N_OPS; ++op) /* warm-up */
    if (sample(op, 0, &sr, &p) < 0)
      die("warm-up verify failed");
  for (long r = 0; r < rounds; ++r)
    for (int j = 0; j < N_OPS; ++j)
    {
      int op = (int)((r + j) % N_OPS);
      double t = sample(op, (int)(r % N_SIGS), &sr, &p);
      if (t < 0)
        die("a verify failed during timing");
      samples[op * rounds + r] = t;
    }

  printf("impl %s\n", ISO_IMPL);
  printf("scheme sqisign_verify %s pk %d sig %d\n", CRYPTO_ALGNAME, CRYPTO_PUBLICKEYBYTES, CRYPTO_BYTES);
  printf("rounds %ld\n", rounds);
  double *v = samples + OP_SQISIGN * rounds;
  double lo = 0, hi = 0;
  for (int k = 0; k < N_SIGS && rounds >= N_SIGS; ++k)
  {
    long n = 0;
    for (long r = k; r < rounds; r += N_SIGS)
      per_sig[n++] = v[r];
    double m = median(per_sig, n);
    lo = k == 0 || m < lo ? m : lo;
    hi = k == 0 || m > hi ? m : hi;
  }
  if (rounds >= N_SIGS)
    printf("per_sig_median_us sqisign_verify %.3f %.3f\n", lo, hi);
  for (int op = 0; op < N_OPS; ++op)
  {
    double *s = samples + op * rounds;
    double med = median(s, rounds);
    printf("op %s batch %d median_us %.3f min_us %.3f\n", OP_NAMES[op], OP_BATCH[op], med, s[0]);
  }
  free(per_sig);
  free(samples);
  return 0;
}
