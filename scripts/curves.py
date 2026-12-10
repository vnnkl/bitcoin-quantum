"""The elliptic curves the P-521 pipeline measures, and what differs between them: op names printed by
the bench binaries, implementations, the EC method each binary must report, and witness sizes.

- p521: tools/p521/p521_bench.c against four libcrypto builds, plus tools/p521/fast.
- p384: the same bench built with -DBENCH_CURVE=384 against the same four libcrypto builds.
- secp384k1: callebtc/secp384k1 (y^2 = x^3 + 10 over 2^384 - 25454517), a libsecp256k1 port with a
  BIP-340-style Schnorr module, timed by tools/secp384k1. Not the b = 7 curve of Roasbeef/secp384k1.
"""
from dataclasses import dataclass, field

import p521_budget as budget

SCHNORR = "schnorr_bip340"


@dataclass(frozen=True)
class Curve:
    name: str
    label: str                  # for titles and spend names
    ecdsa: str                  # op names as printed by the bench binary
    schnorr: str
    parse: str
    schnorr_label: str          # "Schnorr core" (no challenge hash) or "Schnorr verify" (full verify)
    sig: int                    # signature bytes, without hash_type
    pubkey: int                 # key bytes, without the scheme flag
    impls: tuple
    ec_method: dict
    ops_by_impl: dict = field(default_factory=dict)   # impls that lack some op

    @property
    def ops(self):
        return (SCHNORR, self.ecdsa, self.schnorr, self.parse)

    def required_ops(self, impl):
        return self.ops_by_impl.get(impl, self.ops)

    def artifact(self, impl):
        """Manifest key suffix: bench-<this>. P-521 keeps its original names."""
        return impl if self.name == "p521" else f"{self.name}-{impl}"

    def sizes(self):
        return budget.Sizes(p521_sig=self.sig, p521_pubkey=self.pubkey)


_LIBS = ("openssl", "openssl-nistp", "awslc", "boringssl")
_FAST_OPS = (SCHNORR, "p521_schnorr_core", "p521_parse_compressed")
_P384_FAST_OPS = (SCHNORR, "p384_schnorr_core", "p384_parse_compressed")

CURVES = {
    "p521": Curve("p521", "P-521", "p521_ecdsa_verify", "p521_schnorr_core", "p521_parse_compressed",
                  "Schnorr core", 132, 67, _LIBS + ("fast", "fast-portable", "fast-x86"),
                  {"openssl": "generic", "openssl-nistp": "nistp521", "awslc": "builtin", "boringssl": "builtin",
                   "fast": "fast", "fast-portable": "fast-portable", "fast-x86": "fast-x86"},
                  {"fast": _FAST_OPS, "fast-portable": _FAST_OPS, "fast-x86": _FAST_OPS}),
    "p384": Curve("p384", "P-384", "p384_ecdsa_verify", "p384_schnorr_core", "p384_parse_compressed",
                  "Schnorr core", 96, 49, _LIBS + ("fast", "fast-portable"),
                  {"openssl": "generic", "openssl-nistp": "nistp384", "awslc": "builtin", "boringssl": "builtin",
                   "fast": "fast", "fast-portable": "fast-portable"},
                  {"fast": _P384_FAST_OPS, "fast-portable": _P384_FAST_OPS}),
    "secp384k1": Curve("secp384k1", "secp384k1", "secp384k1_ecdsa_verify", "secp384k1_schnorr_verify",
                       "secp384k1_parse_xonly", "Schnorr verify", 96, 48, ("secp384k1",),
                       {"secp384k1": "secp384k1"}),
}


def curve_of_ops(ops):
    """The curve whose op names appear in `ops` (a set of op names from records)."""
    for c in CURVES.values():
        if c.schnorr in ops:
            return c
    raise ValueError(f"no known curve has ops {sorted(ops)}")
