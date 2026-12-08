import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import p521_budget as b  # noqa: E402

SHRINCS_UNITS = 50 / 127


class Encoding(unittest.TestCase):
    def test_compact_size_boundaries(self):
        self.assertEqual([b.compact_size_len(n) for n in (0, 252, 253, 0xFFFF, 0x10000, 0xFFFFFFFF, 1 << 32)],
                         [1, 1, 3, 3, 5, 5, 9])

    def test_push_opcode_boundaries(self):
        self.assertEqual([b.push_len(n) for n in (1, 75, 76, 255, 256, 65535, 65536)], [1, 1, 2, 2, 3, 3, 5])
        with self.assertRaises(ValueError):
            b.push_len(0)

    def test_witness_counts_items_and_lengths(self):
        # 3 items: 1 + (1+133) + (1+70) + (1+1)
        self.assertEqual(b.witness_size([133, 70, 1]), 208)
        # a 549-byte item takes a 3-byte CompactSize
        self.assertEqual(b.witness_size([549]), 1 + 3 + 549)

    def test_control_block(self):
        self.assertEqual([b.control_block_len(d) for d in (0, 1, 2)], [1, 33, 65])


class Scripts(unittest.TestCase):
    def test_single_leaf_script(self):
        # push(68) + flag||67-byte key + OP_CHECKSIG
        self.assertEqual(b.single_leaf_script_len(), 1 + 68 + 1)

    def test_hybrid_leaf_script(self):
        # push(49) + 49 + OP_CHECKSIGVERIFY + push(68) + 68 + OP_CHECKSIG
        self.assertEqual(b.hybrid_leaf_script_len(), 1 + 49 + 1 + 1 + 68 + 1)

    def test_xonly_key_saves_one_byte(self):
        self.assertEqual(b.single_leaf_script_len(b.Sizes(p521_pubkey=66)), 69)


class Budgets(unittest.TestCase):
    def test_single_key_spend(self):
        self.assertEqual((b.single_spend(0).witness_bytes, b.single_spend(0).budget), (208, 258))
        self.assertEqual((b.single_spend(1).witness_bytes, b.single_spend(1).budget), (240, 290))
        self.assertEqual(b.single_spend(1).max_p521_cost, 290)

    def test_single_key_xonly(self):
        self.assertEqual(b.single_spend(0, b.Sizes(p521_pubkey=66)).budget, 257)

    def test_hybrid_stateful(self):
        s = b.hybrid_spend(b.SHRINCS_STATEFUL_MIN, 1, SHRINCS_UNITS)
        self.assertEqual((s.witness_bytes, s.budget, s.other_cost, s.max_p521_cost), (843, 893, 201, 692))

    def test_hybrid_stateless(self):
        s = b.hybrid_spend(b.SHRINCS_STATELESS, 1, SHRINCS_UNITS)
        self.assertEqual((s.witness_bytes, s.budget, s.other_cost, s.max_p521_cost), (6072, 6122, 1100, 5022))

    def test_hybrid_stateful_at_255_compressions(self):
        s = b.hybrid_spend(b.SHRINCS_STATEFUL_548, 1, SHRINCS_UNITS)
        self.assertEqual((s.budget, s.other_cost, s.max_p521_cost), (893, 101, 792))

    def test_fits_is_inclusive(self):
        s = b.single_spend(0)
        self.assertTrue(s.fits(258))
        self.assertFalse(s.fits(259))
        self.assertEqual(b.padding_to_fit(s, 258), 0)
        self.assertEqual(b.padding_to_fit(s, 600), 342)


class Costs(unittest.TestCase):
    def test_compressions_round_up(self):
        self.assertEqual(b.cost_from_compressions(509, 0.4399), 224)
        self.assertEqual(b.cost_from_compressions(2792, 0.4399), 1229)
        self.assertEqual(b.cost_from_compressions(2792, SHRINCS_UNITS), 1100)

    def test_exact_product_is_not_bumped(self):
        self.assertEqual(b.cost_from_compressions(127, SHRINCS_UNITS), 50)

    def test_shrincs_conversion(self):
        self.assertAlmostEqual(b.shrincs_units_per_compression(), 50 / 127)

    def test_multiplier(self):
        self.assertEqual(b.worst_case_multiplier(1000, 250), 4.0)
        self.assertEqual(b.worst_case_multiplier(50, 50), 1.0)
        with self.assertRaises(ValueError):
            b.worst_case_multiplier(100, 0)


class SingleKeyOtherSchemes(unittest.TestCase):
    def test_generic_single_key_matches_p521(self):
        for d in (0, 1):
            s = b.single_key_spend("P-521", 132, 67, d)
            self.assertEqual((s.witness_bytes, s.budget), (b.single_spend(d).witness_bytes, b.single_spend(d).budget))

    def test_sqisign_standard_depth_1(self):
        # items: 200+1 sig, push(84 > 75 -> 2) + flag||83 + OP_CHECKSIG = 87, control block 33
        s = b.single_key_spend("SQIsign", 200, 83, 1)
        self.assertEqual(s.witness_bytes, 1 + (1 + 201) + (1 + 87) + (1 + 33))
        self.assertEqual(s.budget, 375)

    def test_reported_cost_scales_by_schnorr_time(self):
        self.assertEqual(b.cost_from_reported_ms(4.0, 0.05), 4000)
        self.assertEqual(b.cost_from_reported_ms(0.05, 0.05), 50)

    def test_isogeny_rows(self):
        rows = {r["name"]: r for r in b.isogeny_rows(depth=1)}
        sq = rows["SQIsign (standard)"]
        self.assertEqual((sq["budget"], sq["cost"], sq["padding"]), (375, 4000, 3625))
        self.assertAlmostEqual(sq["multiplier"], 4000 / 375)
        self.assertTrue(all(not r["fits"] for r in rows.values()))
        self.assertEqual(set(rows), {"SQIsign (standard)", "SQIsign (dimension 4)", "ECLIPSE"})

    def test_markdown_table_has_one_row_per_scheme_and_depth(self):
        md = b.isogeny_table()
        self.assertEqual(sum(1 for line in md.splitlines() if line.startswith("| SQIsign (standard) |")), 2)
        self.assertIn("ECLIPSE", md)


if __name__ == "__main__":
    unittest.main()
