/*
 * slh_pool: does verifying one SLH-DSA-SHA2-128s signature over and over run faster than verifying
 * different signatures in turn? The counterpart of tools/secp/schnorr_pool_bench.c for the other side
 * of the fair-weight ratio.
 *
 * Input: N records pk[32] || msg[32] || sig[7856] (slhx gen). Two passes over the same records, so
 * the work per record is identical in both:
 *   fixed   each record verified k times back to back; median per record
 *   cycled  k rounds over all records in turn; median per record over the rounds
 * Output: the mean over records of each, and cycled / fixed.
 *
 * Usage: slh_pool <records.bin> <k 3..1001>
 */
#define _GNU_SOURCE 1
#include <oqs/oqs.h>

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define REC_SZ (32 + 32 + 7856)
#define MAX_K 1001
#define MAX_N 4096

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

static double verify_us(OQS_SIG *oqs, const unsigned char *rec, int *ok)
{
  double t0 = now_us();
  *ok &= OQS_SIG_verify(oqs, rec + 32, 32, rec + 64, 7856, rec) == OQS_SUCCESS;
  return now_us() - t0;
}

int main(int argc, char **argv)
{
  int k = argc == 3 ? atoi(argv[2]) : 0, ok = 1;
  FILE *f = argc == 3 ? fopen(argv[1], "rb") : NULL;
  if (k < 3 || k > MAX_K || !f)
  {
    fprintf(stderr, "usage: slh_pool <records.bin> <k 3..%d>\n", MAX_K);
    return 64;
  }
  unsigned char *recs = malloc((size_t)REC_SZ * MAX_N);
  size_t n = recs ? fread(recs, REC_SZ, MAX_N, f) : 0;
  fclose(f);
  OQS_init();
  OQS_SIG *oqs = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s);
  double *t = malloc(sizeof(double) * n * (size_t)k);
  if (n < 2 || !oqs || !t)
  {
    fprintf(stderr, "slh_pool: need at least 2 records and a working liboqs\n");
    return 1;
  }
  double fixed = 0, cycled = 0;
  for (size_t i = 0; i < n; ++i) /* fixed: record i, k times in a row */
  {
    verify_us(oqs, recs + i * REC_SZ, &ok); /* warm-up */
    for (int j = 0; j < k; ++j)
      t[j] = verify_us(oqs, recs + i * REC_SZ, &ok);
    qsort(t, (size_t)k, sizeof(double), cmp_double);
    fixed += t[k / 2];
  }
  for (int j = 0; j < k; ++j) /* cycled: all records in turn, k rounds */
    for (size_t i = 0; i < n; ++i)
      t[i * (size_t)k + (size_t)j] = verify_us(oqs, recs + i * REC_SZ, &ok);
  for (size_t i = 0; i < n; ++i)
  {
    qsort(t + i * (size_t)k, (size_t)k, sizeof(double), cmp_double);
    cycled += t[i * (size_t)k + (size_t)k / 2];
  }
  printf("records %zu k %d ok %d fixed_us %.3f cycled_us %.3f cycled_vs_fixed %.4f\n", n, k, ok, fixed / n,
         cycled / n, cycled / fixed);
  OQS_SIG_free(oqs);
  free(t), free(recs);
  return ok ? 0 : 1;
}
