"""Unit tests for the double-spend models, checked against the authors' published tables."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from models import nakamoto_p, rosenfeld_p, z_for  # noqa: E402


class NakamotoModel(unittest.TestCase):
    def test_matches_nakamoto_2008_table(self):
        # Nakamoto (2008), Sec. 11: q = 0.1 and q = 0.3
        self.assertAlmostEqual(nakamoto_p(0.1, 5), 0.0009137, places=6)
        self.assertAlmostEqual(nakamoto_p(0.1, 10), 0.0000012, places=6)
        self.assertAlmostEqual(nakamoto_p(0.3, 5), 0.1773523, places=6)
        self.assertAlmostEqual(nakamoto_p(0.3, 10), 0.0416605, places=6)

    def test_confirmations_for_one_in_a_thousand(self):
        # Nakamoto (2008), "solving for P less than 0.1%"
        expected = [5, 8, 11, 15, 24, 41, 89, 340]
        self.assertEqual([z_for(q) for q in (0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45)], expected)

    def test_majority_attacker_always_wins(self):
        for z in (0, 6, 100):
            self.assertEqual(nakamoto_p(0.5, z), 1.0)
            self.assertEqual(nakamoto_p(0.6, z), 1.0)

    def test_more_confirmations_never_help_the_attacker(self):
        values = [nakamoto_p(0.25, z) for z in range(30)]
        self.assertTrue(all(a >= b for a, b in zip(values, values[1:])))


class RosenfeldModel(unittest.TestCase):
    def test_matches_rosenfeld_2014_table(self):
        # Rosenfeld (2014), Table 1, q = 10%, n = 1..6 (published values are rounded)
        published = [0.20, 0.056, 0.01712, 0.00546, 0.00178, 0.00059]
        for n, v in zip(range(1, 7), published):
            self.assertLess(abs(rosenfeld_p(0.1, n) - v) / v, 0.02, msg=f"n={n}")

    def test_edge_cases(self):
        self.assertEqual(rosenfeld_p(0.3, 0), 1.0)
        self.assertEqual(rosenfeld_p(0.5, 6), 1.0)

    def test_probability_stays_in_range(self):
        for q in (0.01, 0.1, 0.25, 0.46, 0.49):
            for n in (1, 6, 50, 500):
                p = rosenfeld_p(q, n)
                self.assertGreaterEqual(p, 0.0)
                self.assertLessEqual(p, 1.0)


if __name__ == "__main__":
    unittest.main()
