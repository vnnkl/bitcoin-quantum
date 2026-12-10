/*
 * p521_bench: time P-521 (secp521r1) verification operations with one libcrypto (OpenSSL, AWS-LC
 * or BoringSSL), next to BIP-340 Schnorr verification with libsecp256k1, in the same process.
 *
 * Operations, each the per-call mean of one batch per round:
 *   schnorr_bip340         secp256k1_xonly_pubkey_parse + secp256k1_schnorrsig_verify (the baseline)
 *   p521_ecdsa_verify      ECDSA_do_verify on a prepared EC_KEY and a parsed (r, s); 32-byte digest
 *   p521_schnorr_core      s*G - e*P with EC_POINT_mul (both scalars), affine x and y, compare x with
 *                          R.x and require even y: the elliptic-curve part of a BIP-340-style verify.
 *                          s and e are read from bytes each call; the challenge hash is not computed.
 *   p521_parse_compressed  EC_POINT_oct2point on a 67-byte SEC1 compressed key (decompression)
 *
 * Each round runs one batch of every operation, in an order that rotates per round, so all four see
 * the same drift and load. Before timing, a valid signature must verify and a tampered one must fail
 * for every operation; any failure during timing also aborts.
 *
 * Built with -DBENCH_CURVE=384 the same code times P-384 (secp384r1) instead, with 48-byte scalars, a
 * 49-byte compressed key and op names p384_*.
 *
 * Usage: p521_bench <rounds>   (1..100001)
 */
#define _GNU_SOURCE 1 /* clock_gettime and CLOCK_MONOTONIC_RAW under -std=c11 on glibc */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef P521_IMPL
#define P521_IMPL "unknown"
#endif

#ifndef BENCH_CURVE
#define BENCH_CURVE 521
#endif
#if BENCH_CURVE == 521
#define CURVE_NID NID_secp521r1
#define FIELD_BYTES 66
#define CURVE_TAG "p521"
#elif BENCH_CURVE == 384
#define CURVE_NID NID_secp384r1
#define FIELD_BYTES 48
#define CURVE_TAG "p384"
#else
#error "BENCH_CURVE must be 521 or 384"
#endif
#define COMPRESSED_BYTES (1 + FIELD_BYTES)
#define MAX_ROUNDS 100001
#define N_OPS 4

enum { OP_SCHNORR, OP_ECDSA, OP_SCORE, OP_PARSE };
static const char *const OP_NAMES[N_OPS] = {"schnorr_bip340", CURVE_TAG "_ecdsa_verify", CURVE_TAG "_schnorr_core",
                                             CURVE_TAG "_parse_compressed"};
static const int OP_BATCH[N_OPS] = {16, 4, 4, 4};

typedef struct
{
  secp256k1_context *ctx;
  unsigned char pk[32];
  unsigned char sig[64];
  unsigned char msg[32];
} secp_ref;

typedef struct
{
  EC_GROUP *group;
  BN_CTX *bn;
  EC_KEY *key;          /* prepared ECDSA key */
  ECDSA_SIG *ecdsa;     /* parsed ECDSA signature over dgst */
  unsigned char dgst[32];
  EC_POINT *pub;        /* P = d*G */
  unsigned char pub_comp[COMPRESSED_BYTES];
  BIGNUM *order, *rx;   /* Schnorr: R.x of the nonce point (even y) */
  unsigned char s_bytes[FIELD_BYTES], e_bytes[FIELD_BYTES];
  EC_POINT *tmp;
  BIGNUM *s, *e, *neg_e, *x, *y;
} p521_ref;

static void die(const char *what)
{
  fprintf(stderr, "p521_bench: %s\n", what);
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

/* Same key, message and signature as the prototype's tools/pq_verify_bench.cpp. */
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

/* A fixed, full-width scalar in [1, n-1] from a byte pattern. */
static BIGNUM *pattern_scalar(const BIGNUM *order, BN_CTX *bn, int mul, int add)
{
  unsigned char buf[FIELD_BYTES];
  BIGNUM *v = BN_new();
  for (int i = 0; i < FIELD_BYTES; ++i)
    buf[i] = (unsigned char)(i * mul + add);
  if (!v || !BN_bin2bn(buf, FIELD_BYTES, v) || !BN_nnmod(v, v, order, bn) || BN_is_zero(v))
    die("scalar setup failed");
  return v;
}

static void to_bytes(const BIGNUM *v, unsigned char out[FIELD_BYTES])
{
  if (BN_bn2binpad(v, out, FIELD_BYTES) != FIELD_BYTES)
    die("BN_bn2binpad failed");
}

static void p521_setup(p521_ref *p)
{
  memset(p, 0, sizeof(*p));
  p->group = EC_GROUP_new_by_curve_name(CURVE_NID);
  p->bn = BN_CTX_new();
  p->order = BN_new();
  if (!p->group || !p->bn || !p->order || !EC_GROUP_get_order(p->group, p->order, p->bn))
    die("P-521 group setup failed");
  p->tmp = EC_POINT_new(p->group);
  p->s = BN_new(), p->e = BN_new(), p->neg_e = BN_new(), p->x = BN_new(), p->y = BN_new();
  p->rx = BN_new();
  if (!p->tmp || !p->s || !p->e || !p->neg_e || !p->x || !p->y || !p->rx)
    die("allocation failed");

  BIGNUM *d = pattern_scalar(p->order, p->bn, 13, 7);
  p->pub = EC_POINT_new(p->group);
  p->key = EC_KEY_new();
  if (!p->pub || !p->key || !EC_POINT_mul(p->group, p->pub, d, NULL, NULL, p->bn) ||
      !EC_KEY_set_group(p->key, p->group) || !EC_KEY_set_private_key(p->key, d) ||
      !EC_KEY_set_public_key(p->key, p->pub) || !EC_KEY_check_key(p->key))
    die("P-521 key setup failed");
  if (EC_POINT_point2oct(p->group, p->pub, POINT_CONVERSION_COMPRESSED, p->pub_comp, COMPRESSED_BYTES,
                         p->bn) != COMPRESSED_BYTES)
    die("compressed encoding failed");

  for (int i = 0; i < 32; ++i)
    p->dgst[i] = (unsigned char)(i * 7 + 1);
  p->ecdsa = ECDSA_do_sign(p->dgst, 32, p->key);
  if (!p->ecdsa)
    die("ECDSA_do_sign failed");

  /* Schnorr over P-521: R = k*G with even y, s = k + e*d mod n. e is full width. */
  BIGNUM *k = pattern_scalar(p->order, p->bn, 29, 3);
  BIGNUM *e = pattern_scalar(p->order, p->bn, 31, 17);
  BIGNUM *s = BN_new();
  EC_POINT *r = EC_POINT_new(p->group);
  if (!s || !r || !EC_POINT_mul(p->group, r, k, NULL, NULL, p->bn) ||
      !EC_POINT_get_affine_coordinates(p->group, r, p->rx, p->y, p->bn))
    die("nonce setup failed");
  if (BN_is_odd(p->y) && !BN_sub(k, p->order, k))
    die("nonce negation failed");
  if (!BN_mod_mul(s, e, d, p->order, p->bn) || !BN_mod_add(s, s, k, p->order, p->bn))
    die("s computation failed");
  to_bytes(s, p->s_bytes);
  to_bytes(e, p->e_bytes);
  BN_free(s), BN_free(k), BN_free(e), BN_free(d);
  EC_POINT_free(r);
}

static int p521_ecdsa(p521_ref *p, const unsigned char *dgst)
{
  return ECDSA_do_verify(dgst, 32, p->ecdsa, p->key) == 1;
}

static int p521_schnorr_core(p521_ref *p, const unsigned char *s_bytes)
{
  return BN_bin2bn(s_bytes, FIELD_BYTES, p->s) && BN_bin2bn(p->e_bytes, FIELD_BYTES, p->e) &&
         BN_sub(p->neg_e, p->order, p->e) &&
         EC_POINT_mul(p->group, p->tmp, p->s, p->pub, p->neg_e, p->bn) &&
         EC_POINT_get_affine_coordinates(p->group, p->tmp, p->x, p->y, p->bn) &&
         BN_cmp(p->x, p->rx) == 0 && !BN_is_odd(p->y);
}

static int p521_parse(p521_ref *p, const unsigned char *enc)
{
  return EC_POINT_oct2point(p->group, p->tmp, enc, COMPRESSED_BYTES, p->bn) == 1;
}

/* Run one batch of op; return per-call mean in us, or a negative value if any call failed. */
static double sample(int op, const secp_ref *sr, p521_ref *p)
{
  int ok = 0, n = OP_BATCH[op];
  double t0 = now_us();
  for (int i = 0; i < n; ++i)
  {
    switch (op)
    {
    case OP_SCHNORR: ok += secp_verify(sr, sr->sig); break;
    case OP_ECDSA: ok += p521_ecdsa(p, p->dgst); break;
    case OP_SCORE: ok += p521_schnorr_core(p, p->s_bytes); break;
    default: ok += p521_parse(p, p->pub_comp); break;
    }
  }
  double dt = (now_us() - t0) / n;
  return ok == n ? dt : -1.0;
}

static void sanity(const secp_ref *sr, p521_ref *p)
{
  unsigned char bad64[64], bad32[32], bad66[FIELD_BYTES], badpk[COMPRESSED_BYTES];
  memcpy(bad64, sr->sig, 64), bad64[10] ^= 1;
  memcpy(bad32, p->dgst, 32), bad32[0] ^= 1;
  memcpy(bad66, p->s_bytes, FIELD_BYTES), bad66[FIELD_BYTES - 1] ^= 1;
  memcpy(badpk, p->pub_comp, COMPRESSED_BYTES), badpk[0] = 0x05; /* invalid SEC1 prefix */
  if (!secp_verify(sr, sr->sig) || secp_verify(sr, bad64))
    die("sanity: secp256k1 Schnorr valid/tampered check failed");
  if (!p521_ecdsa(p, p->dgst) || p521_ecdsa(p, bad32))
    die("sanity: P-521 ECDSA valid/tampered check failed");
  if (!p521_schnorr_core(p, p->s_bytes) || p521_schnorr_core(p, bad66))
    die("sanity: P-521 Schnorr core valid/tampered check failed");
  if (!p521_parse(p, p->pub_comp) || EC_POINT_cmp(p->group, p->tmp, p->pub, p->bn) != 0)
    die("sanity: P-521 decompression does not return the key");
  if (p521_parse(p, badpk))
    die("sanity: P-521 decompression accepted an invalid encoding");
}

static const char *ec_method_name(const EC_GROUP *group)
{
#if defined(OPENSSL_IS_BORINGSSL) || defined(OPENSSL_IS_AWSLC)
  (void)group;
  return "builtin";
#elif !defined(OPENSSL_NO_EC_NISTP_64_GCC_128) && BENCH_CURVE == 521
  return EC_GROUP_method_of(group) == EC_GFp_nistp521_method() ? "nistp521" : "other";
#elif !defined(OPENSSL_NO_EC_NISTP_64_GCC_128)
  /* OpenSSL exports no accessor for its nistp384 method; anything but the generic Montgomery code is it. */
  return EC_GROUP_method_of(group) == EC_GFp_mont_method() ? "other" : "nistp384";
#else
  (void)group;
  return "generic";
#endif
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
  p521_ref p;
  secp_setup(&sr);
  p521_setup(&p);
  sanity(&sr, &p);

  double *samples = malloc(sizeof(double) * N_OPS * (size_t)rounds);
  if (!samples)
    die("out of memory");
  for (int op = 0; op < N_OPS; ++op) /* warm-up */
    if (sample(op, &sr, &p) < 0)
      die("warm-up verify failed");
  for (long r = 0; r < rounds; ++r)
    for (int j = 0; j < N_OPS; ++j)
    {
      int op = (int)((r + j) % N_OPS);
      double t = sample(op, &sr, &p);
      if (t < 0)
        die("a verify failed during timing");
      samples[op * rounds + r] = t;
    }

  printf("impl %s\n", P521_IMPL);
  printf("version %s\n", OpenSSL_version(OPENSSL_VERSION));
  printf("ec_method %s\n", ec_method_name(p.group));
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
