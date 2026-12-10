#!/usr/bin/env python3
"""Per-input sigops budget of P-521 and SHRINCS spends under CHECKSIGMUX (leaf version 0xc2).

Pure functions. Every byte size is a parameter of `Sizes`; the defaults state each assumption.
The budget rule is CHECKSIGMUX's: 50 + serialized witness size of the input (CompactSize item count,
then each item with its CompactSize length). A check is debited after verification and the script
fails if the budget falls below zero, so a spend fits when the sum of its check costs <= budget.
"""
import math
from dataclasses import dataclass, field

BUDGET_OFFSET = 50       # BIP 342 / CHECKSIGMUX: budget = 50 + witness size
TAPROOT_CHECK_COST = 50  # BIP 342: one BIP-340 check costs 50
SHRINCS_SCHNORR_COMPRESSIONS = 127  # SHRINCS.md: 1 BIP-340 verify ~ 127 SHA256 compressions
OP_CHECKSIG_LEN = 1
OP_CHECKSIGVERIFY_LEN = 1


@dataclass(frozen=True)
class Sizes:
    p521_sig: int = 132        # fixed-width r||s (ECDSA) or R.x||s (Schnorr), 66 B each; not DER
    hashtype: int = 1          # CHECKSIGMUX requires the hash_type byte (no SIGHASH_DEFAULT)
    scheme_flag: int = 1       # CHECKSIGMUX key = flag || pubkey_data
    p521_pubkey: int = 67      # SEC1 compressed; 66 for an x-only key
    shrincs_pubkey: int = 48   # SHRINCS.md
    cb_base: int = 1           # P2MR (BIP 360) control block: leaf-version byte, no internal key
    cb_per_level: int = 32     # one 32-byte sibling hash per tree level


@dataclass(frozen=True)
class Shrincs:
    name: str
    sig: int                   # signature bytes, without hash_type
    max_compressions: int      # worst-case SHA256 compressions to verify


# The task's pairing: the smallest stateful signature with the largest stateful verify count. Pessimistic:
# SHRINCS.md gives 509 compressions for a maximum-depth (larger) signature.
SHRINCS_STATEFUL_MIN = Shrincs("stateful (548 B, 509 compr.)", 548, 509)
# SHRINCS.md: max 0.465 compressions per byte and min 255 compressions; 255 / 548 = 0.465, so the
# 548-byte signature is the 255-compression one (inferred).
SHRINCS_STATEFUL_548 = Shrincs("stateful (548 B, 255 compr.)", 548, 255)
SHRINCS_STATELESS = Shrincs("stateless (5777 B, 2792 compr.)", 5777, 2792)


def compact_size_len(n):
    if n < 0:
        raise ValueError("negative length")
    return 1 if n < 253 else 3 if n <= 0xFFFF else 5 if n <= 0xFFFFFFFF else 9


def push_len(n):
    """Bytes of the opcode that pushes n bytes (direct push, OP_PUSHDATA1/2/4)."""
    if n < 1:
        raise ValueError("push of nothing")
    return 1 if n <= 75 else 2 if n <= 0xFF else 3 if n <= 0xFFFF else 5


def witness_size(items):
    """Serialized size of one input's witness: item count, then each item's length and bytes."""
    return compact_size_len(len(items)) + sum(compact_size_len(n) + n for n in items)


def control_block_len(depth, sizes=Sizes()):
    if depth < 0:
        raise ValueError("negative depth")
    return sizes.cb_base + sizes.cb_per_level * depth


def p521_key_len(sizes=Sizes()):
    return sizes.scheme_flag + sizes.p521_pubkey


def shrincs_key_len(sizes=Sizes()):
    return sizes.scheme_flag + sizes.shrincs_pubkey


def key_push(key_len):
    return push_len(key_len) + key_len


def single_leaf_script_len(sizes=Sizes()):
    """<p521_key> OP_CHECKSIG"""
    return key_push(p521_key_len(sizes)) + OP_CHECKSIG_LEN


def hybrid_leaf_script_len(sizes=Sizes()):
    """<shrincs_key> OP_CHECKSIGVERIFY <p521_key> OP_CHECKSIG"""
    return (key_push(shrincs_key_len(sizes)) + OP_CHECKSIGVERIFY_LEN
            + key_push(p521_key_len(sizes)) + OP_CHECKSIG_LEN)


def budget(witness_bytes):
    return BUDGET_OFFSET + witness_bytes


def cost_from_compressions(compressions, units_per_compression):
    """Sigops cost of a hash-based check, rounded up to an integer."""
    return math.ceil(compressions * units_per_compression - 1e-9)


def shrincs_units_per_compression():
    """SHRINCS.md's own conversion: 50 budget units per 127 compressions."""
    return TAPROOT_CHECK_COST / SHRINCS_SCHNORR_COMPRESSIONS


@dataclass(frozen=True)
class Spend:
    name: str
    depth: int
    witness_items: tuple       # item lengths, bottom of stack first, script and control block last
    other_cost: int            # cost of the non-P-521 checks (SHRINCS), 0 for a P-521-only leaf
    witness_bytes: int = field(init=False)
    budget: int = field(init=False)
    max_p521_cost: int = field(init=False)   # the largest P-521 cost c that still fits

    def __post_init__(self):
        w = witness_size(self.witness_items)
        object.__setattr__(self, "witness_bytes", w)
        object.__setattr__(self, "budget", budget(w))
        object.__setattr__(self, "max_p521_cost", budget(w) - self.other_cost)

    def fits(self, p521_cost):
        return p521_cost <= self.max_p521_cost


def single_key_spend(name, sig_len, pubkey_len, depth, sizes=Sizes()):
    """`<flag||pubkey> OP_CHECKSIG` leaf of any CHECKSIGMUX scheme: signature + hash_type, script, control block."""
    script = key_push(sizes.scheme_flag + pubkey_len) + OP_CHECKSIG_LEN
    items = (sig_len + sizes.hashtype, script, control_block_len(depth, sizes))
    return Spend(f"{name} leaf, depth {depth}", depth, items, 0)


def single_spend(depth, sizes=Sizes(), label="P-521"):
    """Single-key ECC leaf. `sizes.p521_*` hold the curve's signature and key sizes; `label` names it."""
    return single_key_spend(f"{label} ECC", sizes.p521_sig, sizes.p521_pubkey, depth, sizes)


def hybrid_spend(shrincs, depth, units_per_compression, sizes=Sizes(), label="P-521"):
    """SHRINCS check then P-521 check in one leaf. The SHRINCS signature is on top of the stack."""
    items = (sizes.p521_sig + sizes.hashtype, shrincs.sig + sizes.hashtype, hybrid_leaf_script_len(sizes),
             control_block_len(depth, sizes))
    cost = cost_from_compressions(shrincs.max_compressions, units_per_compression)
    return Spend(f"hybrid SHRINCS {shrincs.name} + {label}, depth {depth}", depth, items, cost)


def worst_case_multiplier(fair_cost, charged_cost):
    """Worst-case block validation time vs Taproot's when a check that takes fair_cost/50 Schnorr
    verifies is charged charged_cost. An attacker repeats checks on one valid signature, so a block
    holds about (budget units)/charged_cost checks, each fair_cost/50 Schnorr long; Taproot's worst
    case is (budget units)/50 checks of one Schnorr each. The ratio is fair_cost/charged_cost."""
    if charged_cost <= 0 or fair_cost <= 0:
        raise ValueError("costs must be positive")
    return fair_cost / charged_cost


def padding_to_fit(spend, p521_cost):
    """Extra witness bytes a spend needs before a P-521 check of this cost fits (0 if it fits).
    Each witness byte adds one budget unit (ignoring CompactSize growth)."""
    return max(0, p521_cost - spend.max_p521_cost)


def cost_from_reported_ms(verify_ms, schnorr_ms):
    """Fair cost from someone else's timings: 50 x verify / Schnorr verify on their machine, rounded up."""
    if verify_ms <= 0 or schnorr_ms <= 0:
        raise ValueError("timings must be positive")
    return math.ceil(TAPROOT_CHECK_COST * verify_ms / schnorr_ms - 1e-9)


@dataclass(frozen=True)
class Reported:
    name: str
    pubkey: int        # bytes, without the scheme flag
    sig: int           # bytes, without hash_type
    verify_ms: float   # one core, as reported


# Reported by Dustin Ray, bitcoindev 2026-12-08, "Another look at isogeny cryptography" (not measured
# here; his hardware is not stated). He gives Schnorr verification as "about 0.05 ms".
ISOGENY_SCHNORR_MS = 0.05
ISOGENY_REPORTED = (
    Reported("SQIsign (standard)", 83, 200, 4.0),
    Reported("SQIsign (dimension 4)", 84, 139, 10.0),
    Reported("ECLIPSE", 83, 206, 8.0),
)


def isogeny_rows(depth, schemes=ISOGENY_REPORTED, schnorr_ms=ISOGENY_SCHNORR_MS, sizes=Sizes()):
    rows = []
    for s in schemes:
        spend = single_key_spend(s.name, s.sig, s.pubkey, depth, sizes)
        cost = cost_from_reported_ms(s.verify_ms, schnorr_ms)
        rows.append({"name": s.name, "depth": depth, "witness": spend.witness_bytes, "budget": spend.budget,
                     "cost": cost, "fits": spend.fits(cost), "padding": padding_to_fit(spend, cost),
                     "multiplier": worst_case_multiplier(cost, spend.budget)})
    return rows


def isogeny_table(depths=(0, 1)):
    lines = ["| scheme | depth | witness B | budget | fair cost (reported) | short by | f / budget |",
             "|---|---|---|---|---|---|---|"]
    for d in depths:
        for r in isogeny_rows(d):
            lines.append(f"| {r['name']} | {d} | {r['witness']} | {r['budget']} | {r['cost']} "
                         f"| {r['padding']} B | {r['multiplier']:.1f}x |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(isogeny_table(), end="")
