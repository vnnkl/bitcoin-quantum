#!/usr/bin/env python3
"""Transaction weights of 1-in and 2-in consolidations per signature scheme.

For each scheme (ML-DSA-44, SLH-DSA-SHA2-128s, Falcon-512 as depth-1 P2MR
leaves, plus a P2TR key-path baseline) and each n_inputs in {1, 2}, build one
transaction that spends n equal-valued outputs with the same spend path into a
single fixed P2TR destination. Every transaction must pass testmempoolaccept
and be mined. Records and run metadata go to results/<host>/tx_weights.json
and a summary table to tx_weights.md.

Run with the patched Core tree's framework, see README.md "Transaction weights".
"""
import ctypes
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ROOT = Path(os.environ.get("BQ_ROOT", REPO.parent / "bitcoin-quantum"))
CORE = ROOT / "build" / "core-pq"
PROTOTYPE = ROOT / "vendor" / "bitcoin-pq-softfork"
HOST_ID = "arm64-apple-m5-max-darwin"
OUT_DIR = REPO / "results" / HOST_ID
sys.path.insert(0, str(CORE / "test" / "functional"))
sys.path.insert(0, str(REPO / "scripts"))

from test_framework.key import ECKey, sign_schnorr, tweak_add_privkey  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.p2mr import SCHEMES, _liboqs, p2mr_construct, p2mr_sighash, pq_keygen, pq_leaf_script  # noqa: E402
from test_framework.script import OP_RETURN, CScript, TaprootSignatureHash, taproot_construct  # noqa: E402
from test_framework.test_framework import BitcoinTestFramework  # noqa: E402
from test_framework.wallet import MiniWallet  # noqa: E402
from tx_weights_md import render  # noqa: E402

FUND = 1_000_000  # sats per input, identical for every case
FEE = 20_000
BASELINE = "P2TR-keypath"
SCHEME_ORDER = [BASELINE, *SCHEMES]
INPUT_COUNTS = (1, 2)
# Fixed destination so every case pays the same scriptPubKey.
DEST_SECRET = bytes(31) + b"\x07"


def git_head(path):
    return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True).strip()


def liboqs_version():
    lib = _liboqs()
    lib.OQS_version.restype = ctypes.c_char_p
    return lib.OQS_version().decode()


def destination_spk():
    k = ECKey()
    k.set(DEST_SECRET, True)
    return taproot_construct(k.get_pubkey().get_bytes()[1:]).scriptPubKey


class Spender:
    """One spend path: knows its scriptPubKey, how to sign, and how to build the witness."""

    def __init__(self, scheme):
        self.scheme = scheme
        if scheme == BASELINE:
            self.key = ECKey()
            self.key.set(bytes(31) + b"\x03", True)
            self.info = taproot_construct(self.key.get_pubkey().get_bytes()[1:])
            self.tweaked_secret = tweak_add_privkey(self.key.get_bytes(), self.info.tweak)
            self.spk = self.info.scriptPubKey
            self.leaf = None
        else:
            self.key = pq_keygen(scheme)
            self.leaf = pq_leaf_script(self.key)
            self.info = p2mr_construct([("pq", self.leaf), ("unused", CScript([OP_RETURN]))])
            self.spk = self.info.scriptPubKey

    def witness(self, tx, utxos, i):
        if self.scheme == BASELINE:
            msg = TaprootSignatureHash(tx, utxos, 0, i)
            return [sign_schnorr(self.tweaked_secret, msg, aux=bytes(32))]
        msg = p2mr_sighash(tx, utxos, i, self.leaf, self.key.info["id"])
        return [self.key.sign(msg), bytes(self.leaf), self.info.control_block("pq")]

    def signatures_deterministic(self, tx, utxos):
        a, b = self.witness(tx, utxos, 0)[0], self.witness(tx, utxos, 0)[0]
        return a == b


class TxWeightsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-vbparams=p2mr:0:9223372036854775807", "-vbparams=pqsig:0:9223372036854775807"]]

    def fund(self, spk):
        res = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=spk, amount=FUND)
        self.generate(self.nodes[0], 1, sync_fun=self.no_op)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(FUND, spk)

    def activate(self):
        node = self.nodes[0]

        def active(dep):
            return node.getdeploymentinfo()["deployments"][dep]["bip9"]["status"] == "active"

        while not (active("p2mr") and active("pqsig")):
            self.generate(node, 16, sync_fun=self.no_op)

    def build_record(self, sp, n, dest):
        node = self.nodes[0]
        funded = [self.fund(sp.spk) for _ in range(n)]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(op) for op, _ in funded]
        tx.vout = [CTxOut(n * FUND - FEE, dest)]
        tx.wit.vtxinwit = [CTxInWitness() for _ in funded]
        utxos = [u for _, u in funded]
        for i in range(n):
            tx.wit.vtxinwit[i].scriptWitness.stack = sp.witness(tx, utxos, i)
        hex_ = tx.serialize().hex()
        res = node.testmempoolaccept([hex_])[0]
        assert res["allowed"], (sp.scheme, n, res)
        txid = node.sendrawtransaction(hex_)
        block = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert txid in node.getblock(block)["tx"], (sp.scheme, n)
        verbose = node.getrawtransaction(txid, True, block)
        assert verbose["weight"] == tx.get_weight(), (verbose["weight"], tx.get_weight())
        assert res["vsize"] == verbose["vsize"]
        return {
            "scheme": sp.scheme,
            "n_inputs": n,
            "weight": verbose["weight"],
            "vsize": verbose["vsize"],
            "txid": txid,
            "tx_hex": hex_,
            "prevouts": [{"txid": f"{op.hash:064x}", "vout": op.n, "amount_sat": u.nValue,
                          "scriptPubKey_hex": bytes(u.scriptPubKey).hex()} for op, u in funded],
            "leaf_script_hex": bytes(sp.leaf).hex() if sp.leaf is not None else None,
            "destination_scriptPubKey_hex": bytes(dest).hex(),
            "signatures_deterministic": sp.signatures_deterministic(tx, utxos),
        }

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)
        self.activate()
        dest = destination_spk()
        records = []
        for scheme in SCHEME_ORDER:
            sp = Spender(scheme)
            for n in INPUT_COUNTS:
                rec = self.build_record(sp, n, dest)
                self.log.info(f"{scheme} {n}-in: {rec['weight']} WU, {rec['vsize']} vB")
                records.append(rec)
        assert len(records) == len(SCHEME_ORDER) * len(INPUT_COUNTS)
        meta = {
            "core_commit": git_head(CORE),
            "prototype_commit": git_head(PROTOTYPE),
            "liboqs_version": liboqs_version(),
            "host_id": HOST_ID,
            "destination_type": "P2TR (witness v1, 34-byte scriptPubKey)",
            "amount_per_input_sat": FUND,
            "fee_sat": FEE,
            "tx_version": 2,
            "sighash": "SIGHASH_DEFAULT (no sighash byte)",
            "leaf_shape": "depth-1 P2MR tree: spent leaf <pubkey> OP_CHECK*SIG plus one sibling leaf (OP_RETURN) as in feature_p2mr_pq.py; control block 33 bytes. A depth-0 tree (1-byte control block) is anyone-can-spend in this prototype, so it cannot carry a signature",
        }
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        (OUT_DIR / "tx_weights.json").write_text(json.dumps({"meta": meta, "records": records}, indent=2) + "\n")
        (OUT_DIR / "tx_weights.md").write_text(render(meta, records))


if __name__ == "__main__":
    TxWeightsTest(__file__).main()
