/*
 * slhx: SLH-DSA-SHA2-128s verify-cost instrumentation and signature grinding.
 *
 * Compiles liboqs 0.16.0's own slh_dsa_c sources (unmodified, from the vendor
 * tree) with -DSLH_EXPERIMENTAL, which turns on the library's built-in
 * sha2_256_compress_count. Including slh_dsa.c here gives access to its static
 * helpers (xmss_node, wots_csum, ...) without editing the vendor file.
 *
 * Keys and messages are derived from integer seeds with SHA-256, so every
 * signature is reproducible from its seeds. All binary records are
 * pk[32] || msg[32] || sig[7856].
 *
 * Subcommands (all output is CSV on stdout, one header line first):
 *   gen   <first> <count> <out.bin>          fresh key, msg and opt_rand per seed
 *   count <in.bin>                           exact compressions + per-layer chain steps
 *   roots <key> <layer> <parent>             chain steps of the 512 messages layer
 *                                            <layer> can sign below tree <parent>
 *   search <key> <msghex> <bits> <value> <worker> <start> <n> <hits>
 *                                            R values whose idx_tree top bits match
 *   eval  <key> <msghex> <Rhex> <out.bin>    sign with a chosen R, count its verify
 *   naive <key> <msghex> <worker> <start> <n>
 *                                            sign n random-R candidates, count each
 */
#include "slh_dsa.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern uint64_t sha2_256_compress_count;

#define N 16
#define PK_SZ 32
#define MSG_SZ 32
#define SIG_SZ 7856
#define REC_SZ (PK_SZ + MSG_SZ + SIG_SZ)
#define LAYERS 7
#define TREE_BITS 54

static const slh_param_t *PRM = &slh_dsa_sha2_128s;

typedef struct
{
  uint8_t sk[4 * N];
  uint8_t pk[PK_SZ];
} slh_key;

static double now_s(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec * 1e-9;
}

/* SHA-256(tag || be64(seed)), truncated to len bytes. */
static void derive(uint8_t *out, size_t len, const char *tag, uint64_t seed)
{
  uint8_t buf[64], h[32];
  size_t t = strlen(tag);
  memcpy(buf, tag, t);
  for (int i = 0; i < 8; i++) buf[t + i] = (uint8_t)(seed >> (56 - 8 * i));
  sha2_256(h, buf, t + 8);
  memcpy(out, h, len);
}

static void make_key(slh_key *k, uint64_t seed)
{
  uint8_t sk_seed[N], sk_prf[N], pk_seed[N];
  derive(sk_seed, N, "slhx/sk_seed", seed);
  derive(sk_prf, N, "slhx/sk_prf", seed);
  derive(pk_seed, N, "slhx/pk_seed", seed);
  slh_keygen_internal(k->sk, k->pk, sk_seed, sk_prf, pk_seed, PRM);
}

static int parse_hex(uint8_t *out, size_t len, const char *hex)
{
  if (strlen(hex) != 2 * len) return 0;
  for (size_t i = 0; i < len; i++)
  {
    unsigned v;
    if (sscanf(hex + 2 * i, "%2x", &v) != 1) return 0;
    out[i] = (uint8_t)v;
  }
  return 1;
}

static void print_hex(FILE *f, const uint8_t *b, size_t len)
{
  for (size_t i = 0; i < len; i++) fprintf(f, "%02x", b[i]);
}

/* WOTS+ chain steps verify spends on message m: sum of (15 - digit). */
static uint32_t chain_steps(const uint8_t *m)
{
  uint32_t vm[SLH_MAX_LEN], s = 0, len = get_len(PRM);
  wots_csum(vm, m, PRM);
  for (uint32_t i = 0; i < len; i++) s += 15 - vm[i];
  return s;
}

/*
 * Replays slh_verify (pure, empty context) and records the chain steps of each
 * hypertree layer's WOTS+ message. Mirrors slh_verify_digest and ht_verify.
 * Returns 1 if the signature verifies.
 */
static int trace_verify(const uint8_t *pk, const uint8_t *m, const uint8_t *sig,
                        uint32_t w[LAYERS])
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M], node[N];
  uint64_t i_tree;
  uint32_t i_leaf;
  size_t st_sz = (PRM->hp + get_len(PRM)) * N;
  const uint8_t *sig_ht = sig + (1 + PRM->k * (1 + PRM->a)) * N;

  PRM->mk_var(&var, pk, NULL, PRM);
  PRM->h_msg(&var, digest, sig, m, MSG_SZ, NULL, 0);
  split_digest(&i_tree, &i_leaf, digest, PRM);

  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  adrs_set_type_and_clear_not_kp(&var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(&var, i_leaf);
  fors_pk_from_sig(&var, node, sig + N, digest);

  adrs_zero(&var);
  adrs_set_tree_address(&var, i_tree);
  for (uint32_t j = 0; j < PRM->d; j++)
  {
    if (j > 0)
    {
      i_leaf = i_tree & ((1 << PRM->hp) - 1);
      i_tree >>= PRM->hp;
      adrs_set_layer_address(&var, j);
      adrs_set_tree_address(&var, i_tree);
      sig_ht += st_sz;
    }
    w[j] = chain_steps(node);
    xmss_pk_from_sig(&var, node, i_leaf, sig_ht, node);
  }
  return memcmp(node, var.pk_root, N) == 0;
}

/* Exact compressions of one slh_verify call (the path OQS_SIG_verify takes). */
static uint64_t counted_verify(const uint8_t *pk, const uint8_t *m, const uint8_t *sig,
                               int *ok)
{
  uint64_t before = sha2_256_compress_count;
  *ok = slh_verify(m, MSG_SZ, sig, SIG_SZ, NULL, 0, pk, PRM);
  return sha2_256_compress_count - before;
}

static void print_count_row(long id, const uint8_t *pk, const uint8_t *m, const uint8_t *sig)
{
  uint32_t w[LAYERS], sum = 0;
  int ok, ok2;
  uint64_t c = counted_verify(pk, m, sig, &ok);
  ok2 = trace_verify(pk, m, sig, w);
  printf("%ld,%d,%llu", id, ok && ok2, (unsigned long long)c);
  for (int j = 0; j < LAYERS; j++)
  {
    printf(",%u", w[j]);
    sum += w[j];
  }
  printf(",%llu\n", (unsigned long long)(c - sum));
}

static void count_header(const char *prefix)
{
  printf("%sid,ok,compressions,w0,w1,w2,w3,w4,w5,w6,fixed\n", prefix);
}

static int write_record(FILE *f, const uint8_t *pk, const uint8_t *m, const uint8_t *sig)
{
  return fwrite(pk, 1, PK_SZ, f) == PK_SZ && fwrite(m, 1, MSG_SZ, f) == MSG_SZ &&
         fwrite(sig, 1, SIG_SZ, f) == SIG_SZ;
}

static int cmd_gen(long first, long count, const char *out)
{
  FILE *f = fopen(out, "wb");
  if (!f)
  {
    perror(out);
    return 1;
  }
  printf("id,key_seed,msg,opt_rand,sign_compressions,sign_s\n");
  for (long id = first; id < first + count; id++)
  {
    slh_key k;
    uint8_t m[MSG_SZ], addrnd[N], sig[SIG_SZ];
    make_key(&k, (uint64_t)id);
    derive(m, MSG_SZ, "slhx/msg", (uint64_t)id);
    derive(addrnd, N, "slhx/opt_rand", (uint64_t)id);
    uint64_t c0 = sha2_256_compress_count;
    double t0 = now_s();
    size_t len = slh_sign(sig, m, MSG_SZ, NULL, 0, k.sk, addrnd, PRM);
    double dt = now_s() - t0;
    if (len != SIG_SZ || !write_record(f, k.pk, m, sig))
    {
      fprintf(stderr, "gen: failed at id %ld\n", id);
      fclose(f);
      return 1;
    }
    printf("%ld,%ld,", id, id);
    print_hex(stdout, m, MSG_SZ);
    printf(",");
    print_hex(stdout, addrnd, N);
    printf(",%llu,%.4f\n", (unsigned long long)(sha2_256_compress_count - c0), dt);
  }
  return fclose(f) != 0;
}

static int cmd_count(const char *in)
{
  FILE *f = fopen(in, "rb");
  uint8_t rec[REC_SZ];
  long id = 0;
  if (!f)
  {
    perror(in);
    return 1;
  }
  count_header("");
  while (fread(rec, 1, REC_SZ, f) == REC_SZ)
    print_count_row(id++, rec, rec + PK_SZ, rec + PK_SZ + MSG_SZ);
  fclose(f);
  return 0;
}

/*
 * Layer j (1..6) signs the root of a layer j-1 XMSS tree. Below the layer j
 * tree at address <parent> there are 512 such trees, at addresses
 * (parent << 9) | t. Print the chain steps each root would cost to verify.
 */
static int cmd_roots(uint64_t key_seed, uint32_t layer, uint64_t parent)
{
  slh_key k;
  slh_var_t var;
  uint8_t root[N];
  if (layer < 1 || layer >= PRM->d)
  {
    fprintf(stderr, "roots: layer must be 1..%u\n", PRM->d - 1);
    return 64;
  }
  make_key(&k, key_seed);
  PRM->mk_var(&var, NULL, k.sk, PRM);
  printf("t,chain_steps,compressions,seconds\n");
  for (uint64_t t = 0; t < (1u << PRM->hp); t++)
  {
    uint64_t c0 = sha2_256_compress_count;
    double t0 = now_s();
    adrs_zero(&var);
    adrs_set_layer_address(&var, layer - 1);
    adrs_set_tree_address(&var, (parent << PRM->hp) | t);
    xmss_node(&var, root, 0, PRM->hp);
    printf("%llu,%u,%llu,%.4f\n", (unsigned long long)t, chain_steps(root),
           (unsigned long long)(sha2_256_compress_count - c0), now_s() - t0);
  }
  return 0;
}

/* Candidate randomizer: be64(worker) || be64(i). Any 16 bytes are a valid R. */
static void candidate_r(uint8_t r[N], uint64_t worker, uint64_t i)
{
  for (int b = 0; b < 8; b++)
  {
    r[b] = (uint8_t)(worker >> (56 - 8 * b));
    r[8 + b] = (uint8_t)(i >> (56 - 8 * b));
  }
}

static int cmd_search(uint64_t key_seed, const uint8_t *m, uint32_t bits, uint64_t value,
                      uint64_t worker, uint64_t start, uint64_t n, uint64_t max_hits)
{
  slh_key k;
  slh_var_t var;
  uint8_t r[N], digest[SLH_MAX_M];
  uint64_t i_tree, hits = 0, i;
  uint32_t i_leaf;
  make_key(&k, key_seed);
  PRM->mk_var(&var, k.pk, NULL, PRM);
  uint64_t c0 = sha2_256_compress_count;
  double t0 = now_s();
  printf("kind,R,tried,compressions,seconds\n");
  for (i = start; i < start + n && hits < max_hits; i++)
  {
    candidate_r(r, worker, i);
    PRM->h_msg(&var, digest, r, m, MSG_SZ, NULL, 0);
    split_digest(&i_tree, &i_leaf, digest, PRM);
    if ((i_tree >> (TREE_BITS - bits)) == value)
    {
      hits++;
      printf("hit,");
      print_hex(stdout, r, N);
      printf(",%llu,%llu,%.4f\n", (unsigned long long)(i - start + 1),
             (unsigned long long)(sha2_256_compress_count - c0), now_s() - t0);
      fflush(stdout);
    }
  }
  printf("done,,%llu,%llu,%.4f\n", (unsigned long long)(i - start),
         (unsigned long long)(sha2_256_compress_count - c0), now_s() - t0);
  return 0;
}

/* Sign m with randomizer r (R is never checked against PRF_msg by a verifier). */
static void sign_with_r(uint8_t *sig, const slh_key *k, const uint8_t *m, const uint8_t *r)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M];
  PRM->mk_var(&var, NULL, k->sk, PRM);
  memcpy(sig, r, N);
  PRM->h_msg(&var, digest, sig, m, MSG_SZ, NULL, 0);
  slh_sign_digest(&var, sig + N, digest);
}

static int cmd_eval(uint64_t key_seed, const uint8_t *m, const uint8_t *r, const char *out)
{
  slh_key k;
  uint8_t sig[SIG_SZ];
  FILE *f = fopen(out, "ab");
  if (!f)
  {
    perror(out);
    return 1;
  }
  make_key(&k, key_seed);
  uint64_t c0 = sha2_256_compress_count;
  double t0 = now_s();
  sign_with_r(sig, &k, m, r);
  uint64_t sign_c = sha2_256_compress_count - c0;
  double sign_s = now_s() - t0;
  if (!write_record(f, k.pk, m, sig))
  {
    fclose(f);
    return 1;
  }
  count_header("sign_compressions,sign_s,");
  printf("%llu,%.4f,", (unsigned long long)sign_c, sign_s);
  print_count_row(0, k.pk, m, sig);
  return fclose(f) != 0;
}

static int cmd_naive(uint64_t key_seed, const uint8_t *m, uint64_t worker, uint64_t start,
                     uint64_t n)
{
  slh_key k;
  uint8_t r[N], sig[SIG_SZ];
  make_key(&k, key_seed);
  count_header("R,sign_compressions,sign_s,");
  for (uint64_t i = start; i < start + n; i++)
  {
    candidate_r(r, worker, i);
    uint64_t c0 = sha2_256_compress_count;
    double t0 = now_s();
    sign_with_r(sig, &k, m, r);
    uint64_t sign_c = sha2_256_compress_count - c0;
    double sign_s = now_s() - t0;
    print_hex(stdout, r, N);
    printf(",%llu,%.4f,", (unsigned long long)sign_c, sign_s);
    print_count_row((long)i, k.pk, m, sig);
    fflush(stdout);
  }
  return 0;
}

static uint64_t num(const char *s) { return strtoull(s, NULL, 0); }

int main(int argc, char **argv)
{
  uint8_t m[MSG_SZ], r[N];
  const char *cmd = argc > 1 ? argv[1] : "";
  if (!strcmp(cmd, "gen") && argc == 5) return cmd_gen((long)num(argv[2]), (long)num(argv[3]), argv[4]);
  if (!strcmp(cmd, "count") && argc == 3) return cmd_count(argv[2]);
  if (!strcmp(cmd, "roots") && argc == 5) return cmd_roots(num(argv[2]), (uint32_t)num(argv[3]), num(argv[4]));
  if (!strcmp(cmd, "search") && argc == 10 && parse_hex(m, MSG_SZ, argv[3]))
    return cmd_search(num(argv[2]), m, (uint32_t)num(argv[4]), num(argv[5]), num(argv[6]),
                      num(argv[7]), num(argv[8]), num(argv[9]));
  if (!strcmp(cmd, "eval") && argc == 6 && parse_hex(m, MSG_SZ, argv[3]) && parse_hex(r, N, argv[4]))
    return cmd_eval(num(argv[2]), m, r, argv[5]);
  if (!strcmp(cmd, "naive") && argc == 7 && parse_hex(m, MSG_SZ, argv[3]))
    return cmd_naive(num(argv[2]), m, num(argv[4]), num(argv[5]), num(argv[6]));
  fprintf(stderr, "usage: see the header of tools/slh/slhx.c\n");
  return 64;
}
