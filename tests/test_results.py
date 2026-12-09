"""Runs the full analysis once, then checks the data and the headline numbers reported in the paper."""
import csv
import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA, RES = os.path.join(ROOT, "data"), os.path.join(ROOT, "results")


def rows(name):
    with open(os.path.join(RES, name), newline="") as f:
        return list(csv.DictReader(f))


class Results(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable, os.path.join(ROOT, "src", "analysis.py")],
                       check=True, cwd=ROOT, stdout=subprocess.DEVNULL)

    def test_incident_data(self):
        with open(os.path.join(DATA, "defillama_hacks_2026-12-07.json")) as f:
            raw = json.load(f)
        self.assertEqual(raw["count"], 1395)
        self.assertEqual(len(raw["data"]), 1395)
        total = sum(float(r["amount_usd"] or 0) for r in raw["data"])
        self.assertAlmostEqual(total / 1e9, 27.68, places=2)

    def test_loss_by_layer(self):
        layer = {r["layer"]: r for r in rows("e1_loss_by_layer.csv")
                 if r["subset"] == "All incidents" and r["rule"] == "layer"}
        self.assertEqual(layer["Off-chain operations"]["incident_share_pct"], "24.5")
        self.assertEqual(layer["Off-chain operations"]["value_share_pct"], "70.9")
        self.assertEqual(layer["Consensus (51%)"]["value_share_pct"], "0.1")

    def test_by_system(self):
        def share(subset, name):
            return next(r["value_share_pct"] for r in rows("e1_loss_by_layer.csv")
                        if r["subset"] == subset and r["rule"] == "layer" and r["layer"] == name)
        self.assertEqual(share("Custodial exchanges", "Off-chain operations"), "96.6")
        self.assertEqual(share("On-chain protocols", "On-chain code"), "71.8")

    def test_bitcoin_concentration(self):
        for r in rows("e2_bitcoin_concentration.csv"):
            self.assertEqual(r["nakamoto_coefficient"], "3", msg=r["window"])

    def test_double_spend_at_six_confirmations(self):
        six = next(r for r in rows("v5_rosenfeld.csv") if r["confirmations"] == "6")
        self.assertAlmostEqual(float(six["top2_rosenfeld"]), 0.79, places=2)
        self.assertAlmostEqual(float(six["largest_pool_rosenfeld"]), 0.11, places=2)


if __name__ == "__main__":
    unittest.main()
