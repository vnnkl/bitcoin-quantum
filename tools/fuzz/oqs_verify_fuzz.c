// Standalone libFuzzer harness for the three liboqs verifiers the prototype uses, in plain C so
// that it can run under MemorySanitizer without an instrumented C++ standard library.
// Input: scheme byte (mod 3), 32-byte message, public key, signature, at the scheme's exact
// sizes; shorter inputs are skipped and trailing bytes ignored. Same checks as the prototype's
// pqsig_verify target: no crash, and the same answer twice.
#include <oqs/oqs.h>

#include <stdint.h>
#include <stdlib.h>

static const char *const ALGS[3] = {OQS_SIG_alg_ml_dsa_44, OQS_SIG_alg_slh_dsa_pure_sha2_128s,
                                    OQS_SIG_alg_falcon_padded_512};
static OQS_SIG *sigs[3];

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    OQS_init();
    for (int i = 0; i < 3; ++i) {
        sigs[i] = OQS_SIG_new(ALGS[i]);
        if (!sigs[i]) abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 + 32) return 0;
    OQS_SIG *s = sigs[data[0] % 3];
    const uint8_t *msg = data + 1, *pk = msg + 32, *sig = pk + s->length_public_key;
    if (size < 1 + 32 + s->length_public_key + s->length_signature) return 0;
    const OQS_STATUS r1 = OQS_SIG_verify(s, msg, 32, sig, s->length_signature, pk);
    const OQS_STATUS r2 = OQS_SIG_verify(s, msg, 32, sig, s->length_signature, pk);
    if (r1 != r2) abort();
    return 0;
}
