import unittest

from scripts import slh_report as r


class LayerModel(unittest.TestCase):
    def test_distribution_is_complete(self):
        self.assertAlmostEqual(sum(r.LAYER.values()), 1.0, places=12)
        self.assertAlmostEqual(sum(r.TOTAL.values()), 1.0, places=12)

    def test_layer_cost_is_a_multiple_of_15_between_45_and_510(self):
        # csum - hexdigitsum(csum) is divisible by 15 because 16 = 1 (mod 15).
        self.assertTrue(all(w % 15 == 0 for w in r.LAYER))
        self.assertEqual((min(r.LAYER), max(r.LAYER)), (45, 510))

    def test_total_bounds(self):
        self.assertEqual(max(r.TOTAL), r.THEORETICAL_MAX)
        self.assertEqual(r.THEORETICAL_MAX, 3894)
        self.assertEqual(r.tail(r.TOTAL, r.THEORETICAL_MAX), 0)

    def test_expected_max_of_one_is_the_mean(self):
        self.assertAlmostEqual(r.expected_max(r.LAYER, 1), r.moments(r.LAYER)[0], places=9)

    def test_expected_max_grows_with_candidates(self):
        self.assertLess(r.expected_max(r.LAYER, 10), r.expected_max(r.LAYER, 512))


class Ordering(unittest.TestCase):
    def test_hits_interleave_round_robin_by_worker(self):
        hits = [{"worker": w, "i": i} for w, n in ((1, 3), (2, 1)) for i in range(n)]
        self.assertEqual([(h["worker"], h["i"]) for h in r.ordered_hits(hits)], [(1, 0), (2, 0), (1, 1), (1, 2)])


if __name__ == "__main__":
    unittest.main()
