/*
 * slh_time: time SLH-DSA-SHA2-128s verification of recorded signatures with the
 * consensus build of liboqs (OQS_SIG_verify, the call pqsig.cpp makes), next to
 * BIP340 Schnorr verification with libsecp256k1 in the same process.
 *
 * Input: records pk[32] || msg[32] || sig[7856] (see slhx.c).
 * For each record, takes k samples of three things, reversing their order on every
 * other sample so all see the same drift and load:
 *   slh       one SLH-DSA verify;
 *   schnorr   a batch of SCHNORR_BATCH bare secp256k1_schnorrsig_verify calls on a parsed
 *             key (per-call mean), the prototype's baseline in tools/pq_verify_bench.cpp;
 *   checksig  the same with x-only key parse + verify per call, what a tapscript CHECKSIG
 *             does and what tools/p521 and tools/iso time.
 * Output CSV per record: min and median of each.
 *
 * Usage: slh_time <records.bin> <k>
 */
#include <oqs/oqs.h>
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PK_SZ 32
#define MSG_SZ 32
#define SIG_SZ 7856
#define REC_SZ (PK_SZ + MSG_SZ + SIG_SZ)
#define SCHNORR_BATCH 8
#define MAX_K 1001

typedef struct
{
  secp256k1_context *ctx;
  secp256k1_xonly_pubkey xpk;
  unsigned char pk[32];
  unsigned char sig[64];
  unsigned char msg[32];
} schnorr_ref;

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

/* Same key, message and signature as the prototype's tools/pq_verify_bench.cpp. */
static int schnorr_setup(schnorr_ref *s)
{
  unsigned char seckey[32];
  secp256k1_keypair kp;
  for (int i = 0; i < 32; ++i)
  {
    s->msg[i] = (unsigned char)(i * 7 + 1);
    seckey[i] = (unsigned char)(i + 1);
  }
  s->ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
  return s->ctx && secp256k1_keypair_create(s->ctx, &kp, seckey) &&
         secp256k1_keypair_xonly_pub(s->ctx, &s->xpk, NULL, &kp) &&
         secp256k1_xonly_pubkey_serialize(s->ctx, s->pk, &s->xpk) &&
         secp256k1_schnorrsig_sign32(s->ctx, s->sig, s->msg, &kp, NULL) &&
         secp256k1_schnorrsig_verify(s->ctx, s->sig, s->msg, 32, &s->xpk);
}

static int schnorr_verify(const schnorr_ref *s)
{
  return secp256k1_schnorrsig_verify(s->ctx, s->sig, s->msg, 32, &s->xpk);
}

static int schnorr_checksig(const schnorr_ref *s)
{
  secp256k1_xonly_pubkey xpk;
  return secp256k1_xonly_pubkey_parse(s->ctx, &xpk, s->pk) &&
         secp256k1_schnorrsig_verify(s->ctx, s->sig, s->msg, 32, &xpk);
}

/* Per-call mean of one batch; returns -1 if any verify failed. */
static double schnorr_sample(const schnorr_ref *s, int (*check)(const schnorr_ref *))
{
  int ok = 0;
  double t0 = now_us();
  for (int i = 0; i < SCHNORR_BATCH; i++)
    ok += check(s);
  double dt = (now_us() - t0) / SCHNORR_BATCH;
  return ok == SCHNORR_BATCH ? dt : -1;
}

int main(int argc, char **argv)
{
  static double slh[MAX_K], sch[MAX_K], chk[MAX_K];
  unsigned char rec[REC_SZ];
  schnorr_ref s;
  int k = argc == 3 ? atoi(argv[2]) : 0;
  if (k < 1 || k > MAX_K)
  {
    fprintf(stderr, "usage: slh_time <records.bin> <k 1..%d>\n", MAX_K);
    return 64;
  }
  FILE *f = fopen(argv[1], "rb");
  if (!f)
  {
    perror(argv[1]);
    return 1;
  }
  OQS_init();
  OQS_SIG *oqs = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s);
  if (!oqs || oqs->length_signature != SIG_SZ || !schnorr_setup(&s))
  {
    fprintf(stderr, "slh_time: setup failed\n");
    return 1;
  }
  printf("id,ok,slh_min_us,slh_med_us,schnorr_min_us,schnorr_med_us,checksig_min_us,checksig_med_us,"
         "k,liboqs\n");
  for (long id = 0; fread(rec, 1, REC_SZ, f) == REC_SZ; id++)
  {
    const unsigned char *pk = rec, *msg = rec + PK_SZ, *sig = rec + PK_SZ + MSG_SZ;
    int ok = OQS_SIG_verify(oqs, msg, MSG_SZ, sig, SIG_SZ, pk) == OQS_SUCCESS;
    for (int i = 0; i < k; i++)
    {
      if (i & 1)
      {
        chk[i] = schnorr_sample(&s, schnorr_checksig);
        sch[i] = schnorr_sample(&s, schnorr_verify);
      }
      double t0 = now_us();
      ok &= OQS_SIG_verify(oqs, msg, MSG_SZ, sig, SIG_SZ, pk) == OQS_SUCCESS;
      slh[i] = now_us() - t0;
      if (!(i & 1))
      {
        sch[i] = schnorr_sample(&s, schnorr_verify);
        chk[i] = schnorr_sample(&s, schnorr_checksig);
      }
      ok &= sch[i] > 0 && chk[i] > 0;
    }
    qsort(slh, k, sizeof(double), cmp_double);
    qsort(sch, k, sizeof(double), cmp_double);
    qsort(chk, k, sizeof(double), cmp_double);
    printf("%ld,%d,%.3f,%.3f,%.4f,%.4f,%.4f,%.4f,%d,%s\n", id, ok, slh[0], slh[k / 2], sch[0],
           sch[k / 2], chk[0], chk[k / 2], k, OQS_version());
    fflush(stdout);
  }
  fclose(f);
  OQS_SIG_free(oqs);
  return 0;
}
