import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from tx_weights_md import render  # noqa: E402

META = dict(amount_per_input_sat=1, destination_type="P2TR", tx_version=2, sighash="s", leaf_shape="l",
            core_commit="c", prototype_commit="p", liboqs_version="v")


def recs(w):
    return [dict(scheme=s, n_inputs=n, weight=w[s][n - 1]) for s in w for n in (1, 2)]


class RenderTest(unittest.TestCase):
    def test_marginal_and_ratio(self):
        w = {"P2TR-keypath": (444, 674), "ML-DSA-44": (4155, 8096),
             "SLH-DSA-SHA2-128s": (8307, 16400), "Falcon-512": (1986, 3758)}
        out = render(META, recs(w))
        self.assertIn("| ML-DSA-44 | 4155 | 8096 | 3941 | 9.36 | 4156 | -1 |", out)
        self.assertIn("| P2TR-keypath | 444 | 674 | 230 | 1.00 | 444 | +0 |", out)


if __name__ == "__main__":
    unittest.main()
