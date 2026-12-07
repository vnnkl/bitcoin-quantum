#!/usr/bin/env python3
"""Write seed corpora that reach the PQ verifiers: valid (msg, pk, sig) triples and valid P2MR spends.

Random bytes almost never form a valid ML-DSA-44, SLH-DSA-SHA2-128s or Falcon-512 signature, so
without these seeds a fuzzer stays in the size and header checks. Keys, signatures and P2MR
construction come from the patched tree's functional test framework (liboqs via ctypes). liboqs
randomness is replaced by a seeded generator, so a given --seed writes the same files.

    PQ_LIBOQS=<liboqs.dylib|.so> python3 scripts/fuzz_seeds.py --core build/fuzz/core --out build/fuzz/seeds

One directory per target: pqsig_verify, pqsig_malleate, p2mr_script, script_flags, oqs_verify.
"""
import argparse
import ctypes
import hashlib
import os
import random
import re
import struct
import sys

sys.dont_write_bytecode = True  # never write into the patched tree
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fdp_writer import FdpWriter, consume_script  # noqa: E402

SCHEME_NAMES = ("ML-DSA-44", "SLH-DSA-SHA2-128s", "Falcon-512")  # order of PQScheme 1..3 and of pqsig.cpp's ALL[]
P2MR_MAX_STACK_ITEM = 9000  # p2mr_script: ConsumeIntegralInRange<size_t>(0, 9000) per stack element


def load_framework(core):
    sys.path.insert(0, os.path.join(core, "test", "functional"))
    import test_framework.messages as messages
    import test_framework.p2mr as p2mr
    import test_framework.script as script
    return messages, p2mr, script


def seed_liboqs(p2mr, rng):
    """Route liboqs randombytes through `rng`; keep the callback alive for the process lifetime."""
    lib = p2mr._liboqs()
    cb_type = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)

    def fill(buf, n):
        ctypes.memmove(buf, rng.randbytes(n), n)
    cb = cb_type(fill)
    lib.OQS_randombytes_custom_algorithm.argtypes = [cb_type]
    lib.OQS_randombytes_custom_algorithm(cb)
    return cb


def flag_bits(core):
    """SCRIPT_VERIFY_* bit positions, read from the patched interpreter.h enum."""
    with open(os.path.join(core, "src", "script", "interpreter.h"), encoding="utf-8") as f:
        text = f.read()
    body = text.split("enum class script_verify_flag_name", 1)[1].split("SCRIPT_VERIFY_END_MARKER", 1)[0]
    names = re.findall(r"^\s*(SCRIPT_VERIFY_[A-Z0-9_]+),", body, re.M)
    return {n[len("SCRIPT_VERIFY_"):]: 1 << i for i, n in enumerate(names)}


def write(out, target, name, data):
    d = os.path.join(out, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as f:
        f.write(data)


class Seeds:
    def __init__(self, core, out, rng):
        self.messages, self.p2mr, self.script = load_framework(core)
        self.out, self.rng, self.flags = out, rng, flag_bits(core)
        self._cb = seed_liboqs(self.p2mr, rng)
        self.keys = {s: [self.p2mr.pq_keygen(s) for _ in range(2)] for s in SCHEME_NAMES}

    # ---- raw verifier targets ----

    def triples(self, count):
        for idx, scheme in enumerate(SCHEME_NAMES):
            info = self.p2mr.SCHEMES[scheme]
            for i in range(count):
                key = self.keys[scheme][i % 2]
                msg = self.rng.randbytes(32)
                sig = key.sign(msg)
                assert key.verify(msg, sig)
                tag = f"{scheme}-{i}"
                # pqsig_verify: PickValueInArray, msg, exact, pk, sig, header tweak.
                exact = FdpWriter().integral(idx, 0, 2).raw(msg).boolean(True).raw(key.pubkey).raw(sig).boolean(i % 2)
                write(self.out, "pqsig_verify", f"{tag}-exact", exact.build())
                sized = (FdpWriter().integral(idx, 0, 2).raw(msg).boolean(False)
                         .integral(info["pk"], 0, 2 * info["pk"]).raw(key.pubkey)
                         .integral(info["sig"], 0, 2 * info["sig"]).raw(sig))
                write(self.out, "pqsig_verify", f"{tag}-sized", sized.build())
                # oqs_verify (standalone C harness): scheme byte, msg, pk, sig.
                write(self.out, "oqs_verify", tag, bytes([idx]) + msg + key.pubkey + sig)
            # pqsig_malleate: the unedited triple, and one edit of each field.
            write(self.out, "pqsig_malleate", f"{scheme}-none", FdpWriter().integral(idx, 0, 2).build())
            for field, size in enumerate((32, info["pk"], info["sig"])):
                w = FdpWriter().integral(idx, 0, 2).integral(field + (field == 2), 0, 3, 32)
                w.integral(size // 2, 0, size - 1).integral(1, 1, 255, 8)
                write(self.out, "pqsig_malleate", f"{scheme}-edit{field}", w.build())

    # ---- P2MR spends ----

    def leaf_cases(self):
        """(name, leaf script, signers, extra stack, hash_type). signers: list of (scheme, key) or None
        (empty signature), bottom of the stack first."""
        s = self.script
        ml, slh, fal = (self.keys[n][0] for n in SCHEME_NAMES)
        op = {n: self.p2mr.SCHEMES[n]["op"] for n in SCHEME_NAMES}
        cases = []
        for name, key in zip(SCHEME_NAMES, (ml, slh, fal)):
            o = op[name]
            cases += [
                (f"{name}-checksig", s.CScript([key.pubkey, o]), [key], 0),
                (f"{name}-all", s.CScript([key.pubkey, o]), [key], s.SIGHASH_ALL),
                (f"{name}-single-acp", s.CScript([key.pubkey, o]), [key], s.SIGHASH_SINGLE | s.SIGHASH_ANYONECANPAY),
                (f"{name}-none", s.CScript([key.pubkey, o]), [key], s.SIGHASH_NONE),
                (f"{name}-verify", s.CScript([key.pubkey, s.CScriptOp(o + 1), s.OP_1]), [key], 0),
                (f"{name}-empty-not", s.CScript([key.pubkey, o, s.OP_NOT]), [None], 0),
            ]
        # 2-of-3 across schemes: ML-DSA, then Falcon ADD, then SLH-DSA ADD; one signature left empty.
        multi = s.CScript([ml.pubkey, op["ML-DSA-44"], fal.pubkey, s.CScriptOp(op["Falcon-512"] + 2),
                           slh.pubkey, s.CScriptOp(op["SLH-DSA-SHA2-128s"] + 2), s.OP_2, s.OP_NUMEQUAL])
        cases += [("multi-2of3-noslh", multi, [None, fal, ml], 0), ("multi-2of3-noml", multi, [slh, fal, None], 0)]
        return cases

    def tree(self, leaf, depth):
        siblings = [self.rng.randbytes(32) for _ in range(depth)]
        k = self.p2mr.tapleaf_hash(bytes(leaf))
        for sib in siblings:
            k = self.p2mr.tapbranch_hash(k, sib)
        return siblings, k

    def stack_for(self, tx, spent, n_in, leaf, signers, hash_type, annex):
        stack = []
        for key in signers:
            if key is None:
                stack.append(b"")
                continue
            sh = self.p2mr.p2mr_sighash(tx, spent, n_in, bytes(leaf), key.info["id"], hash_type, annex)
            sig = key.sign(sh)
            assert key.verify(sh, sig)
            stack.append(sig + (bytes([hash_type]) if hash_type else b""))
        return stack

    def p2mr_script(self):
        m, s = self.messages, self.script
        for i, (name, leaf, signers, hash_type) in enumerate(self.leaf_cases()):
            depth, annex = 1 + i % 3, bytes([s.ANNEX_TAG, 1, 2]) if i % 4 == 3 else None
            siblings, root = self.tree(leaf, depth)
            tx = m.CTransaction()
            tx.version = 2
            tx.vin = [m.CTxIn(m.COutPoint(1, 0), b"", 0xffffffff)]
            tx.vout = [m.CTxOut(1000, s.CScript([s.OP_TRUE]))]
            spent = [m.CTxOut(2000, s.CScript([s.OP_2, root]))]
            stack = self.stack_for(tx, spent, 0, leaf, signers, hash_type, annex)
            assert len(stack) <= 8 and all(len(e) <= P2MR_MAX_STACK_ITEM for e in stack)
            w = consume_script(FdpWriter(), bytes(leaf))
            w.integral(len(stack), 0, 8, 32)
            for e in stack:
                w.integral(len(e), 0, P2MR_MAX_STACK_ITEM).raw(e)
            w.boolean(True)              # leaf version: tapscript
            w.integral(1, 0, 9, 32)      # control byte parity bit set
            w.integral(depth, 0, 3, 32)
            for sib in siblings:
                w.raw(sib)
            w.boolean(annex is not None)
            w.boolean(True)              # SCRIPT_VERIFY_P2MR_PQSIG
            w.boolean(i % 2 == 0)        # DISCOURAGE_* flags
            write(self.out, "p2mr_script", name, w.build())

    def script_flags(self):
        """Two-input transactions spending P2MR outputs, in the script_flags target's format."""
        m, s, f = self.messages, self.script, self.flags
        verify = (f["P2SH"] | f["WITNESS"] | f["TAPROOT"] | f["P2MR"] | f["P2MR_PQSIG"] | f["NULLFAIL"]
                  | f["MINIMALIF"] | f["CLEANSTACK"] | f["STRICTENC"] | f["DERSIG"] | f["LOW_S"] | f["NULLDUMMY"]
                  | f["MINIMALDATA"] | f["CHECKLOCKTIMEVERIFY"] | f["CHECKSEQUENCEVERIFY"])
        cases = self.leaf_cases()
        for i in range(len(cases)):
            pair = [cases[i], cases[(i + 7) % len(cases)]]
            tx = m.CTransaction()
            tx.vin = [m.CTxIn(m.COutPoint(int.from_bytes(self.rng.randbytes(32), "little"), j), b"", 0xfffffffd)
                      for j in range(2)]
            tx.vout = [m.CTxOut(4000 - 300 * j, s.CScript([s.OP_TRUE])) for j in range(2)]
            built = [(leaf, signers, ht, *self.tree(leaf, 1 + j)) for j, (_, leaf, signers, ht) in enumerate(pair)]
            spent = [m.CTxOut(5000, s.CScript([s.OP_2, root])) for (_, _, _, _, root) in built]
            tx.wit.vtxinwit = []
            for j, (leaf, signers, ht, siblings, _) in enumerate(built):
                wit = m.CTxInWitness()
                wit.scriptWitness.stack = self.stack_for(tx, spent, j, leaf, signers, ht, None) + [
                    bytes(leaf), bytes([s.LEAF_VERSION_TAPSCRIPT | 1]) + b"".join(siblings)]
                tx.wit.vtxinwit.append(wit)
            fuzzed = [f["P2MR_PQSIG"], f["DISCOURAGE_OP_SUCCESS"], f["CLEANSTACK"]][i % 3]
            data = tx.serialize_with_witness() + struct.pack("<QQ", verify, fuzzed)
            data += b"".join(o.serialize() for o in spent)
            write(self.out, "script_flags", f"{pair[0][0]}+{pair[1][0]}", data)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--core", required=True, help="patched Core tree (for test/functional and interpreter.h)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--count", type=int, default=4, help="valid triples per scheme")
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args(argv[1:])
    if not os.environ.get("PQ_LIBOQS"):
        raise SystemExit("set PQ_LIBOQS to a shared liboqs 0.16.0 (signing only)")
    seeds = Seeds(os.path.abspath(args.core), args.out, random.Random(args.seed))
    seeds.triples(args.count)
    seeds.p2mr_script()
    seeds.script_flags()
    for target in sorted(os.listdir(args.out)):
        d = os.path.join(args.out, target)
        files = sorted(os.listdir(d))
        h = hashlib.sha256()
        for n in files:
            with open(os.path.join(d, n), "rb") as fh:
                h.update(n.encode() + b"\0" + fh.read())
        size = sum(os.path.getsize(os.path.join(d, n)) for n in files)
        print(f"{target}\t{len(files)} files\t{size} bytes\tsha256 {h.hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
