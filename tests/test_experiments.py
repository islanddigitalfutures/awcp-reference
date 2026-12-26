"""The experiments on small samples, and checks against known results."""
import math
import random
import subprocess
import sys
import unittest
from dataclasses import fields
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
import e1_conformance as e1
import e1_lifecycle as e1b
import e3_revocation as e3
import e4_evidence as e4
import e6_reviewers as e6
from awcp import Controls
from awcp.assessment import BREACH, CARE


class Conformance(unittest.TestCase):
    def test_sampled_sweep_is_clean(self):
        r = e1.sweep(Controls(), 5, (2,))
        self.assertEqual(sum(r["violations"].values()), 0)
        self.assertGreater(r["executions"], 0)

    def test_sweep_detects_every_missing_control(self):
        for f in fields(Controls):
            v = e1.sweep(Controls().without(f.name), 5, (2,))["violations"]
            self.assertGreater(sum(v.values()), 0, f.name)

    def test_lifecycle(self):
        self.assertEqual(e1b.explore(Controls(), 3)["violations"], {})
        self.assertTrue(e1b.explore(Controls().without("revalidation"), 3)["violations"])


class Simulations(unittest.TestCase):
    def test_revocation_matches_the_formula(self):
        rng = random.Random(1)
        for d, kw in (("notice", dict(depth=2)), ("lease", dict(lease=5)), ("check", {}),
                      ("awcp", dict(delta=0.05))):
            xs = [e3.interval_actions(d, rng, **kw) for _ in range(20_000)]
            self.assertAlmostEqual(sum(xs) / len(xs), e3.expected(d, **kw), delta=0.15)

    def test_office_matches_erlang_c(self):
        for c, load in ((1, 0.5), (2, 0.7), (5, 0.8)):
            a = c * load
            top = a ** c / math.factorial(c) / (1 - load)
            wait_p = top / (sum(a ** k / math.factorial(k) for k in range(c)) + top)
            want = wait_p * e6.REVIEW / (c * (1 - load))
            got = sum(e6.office(c, load, 100_000, s, deadline=math.inf)["time"]
                      for s in range(4)) / 4
            self.assertAlmostEqual(got / (want + e6.REVIEW), 1, delta=0.05)

    def test_deadline_bounds_the_time_to_a_decision(self):
        r = e6.office(1, 5.0, 20_000, 1)
        self.assertLessEqual(r["time"], e6.DEADLINE)
        self.assertAlmostEqual(r["expired"], 0.8, delta=0.05)   # capacity is one case in five


class Evidence(unittest.TestCase):
    def test_each_item_is_needed(self):
        for i in e4.REVEALS:
            self.assertLess(e4.sufficiency([j for j in e4.REVEALS if j != i]), 1)

    def test_reconstruction(self):
        s, kinds, _ = e4.score(400, 3)
        self.assertEqual(set(kinds), set(e4.BREACHES))
        for k in (BREACH, CARE):
            self.assertEqual(s["Complete"]["screened"][k]["correct"], 1)
            for c in s:                        # screened records never mislead
                self.assertEqual(s[c]["screened"][k]["wrong"], 0, c)

    def test_receipt_must_match_the_authorized_call(self):
        rng = e4.random.Random(5)
        for _ in range(200):
            rec, x, truth, breach, trust = e4.make_incident(rng)
            if breach != "none" or x["mandate"] != "D":
                continue
            facts = lambda **k: e4.reconstruct(rec, {**x, **k})
            self.assertTrue(facts()["decision_execute"])
            for change in (dict(mandate="D2"), dict(build="v9"), dict(agent="lead"),
                           dict(params={**x["params"], "amount": 7.0}), dict(action="tx0"),
                           dict(time=0.0)):
                self.assertFalse(facts(**change)["decision_execute"], change)


class CommittedEvidence(unittest.TestCase):
    """Receipts and approval consumption are read from committed records."""

    def incident(self, kind, n=20):
        rng, found = random.Random(7), 0
        while found < n:
            rec, x, truth, breach, trust = e4.make_incident(rng)
            if breach == kind:
                found += 1
                yield rec, x, trust

    def told(self, rec, x, trust):
        return e4.assess_partial(e4.reconstruct(rec, x, trust))[BREACH]

    def test_omitting_the_first_receipt_cannot_hide_a_repetition(self):
        for rec, x, trust in self.incident("authorized call repeated"):
            self.assertIs(self.told(rec, x, trust), True)
            first, full = rec.receipts[-2], rec.receipts
            self.assertEqual(first["action"], x["action"])
            for items in ([y for y in full if y is not first], [x], full[-1:], full[:-1],
                          full[:-2] + [x, first], full[:-2] + [first, first, x], None):
                rec.receipts = items
                self.assertIsNone(self.told(rec, x, trust), items and len(items))

    def test_receipt_outside_the_commitment_is_not_relied_on(self):
        for rec, x, trust in self.incident("none"):
            later = e4.ReceiptLog(e4.KEY)
            later.receipts, later.head = list(rec.receipts), trust.receipts
            y = later.write(**{k: v for k, v in x.items() if k not in ("serial", "prev", "seal")})
            self.assertIsNone(self.told(rec, y, trust))

    def test_consumption_is_read_from_the_ledger(self):
        n = 0
        for rec, x, trust in self.incident("none", 60):
            mine = [a for a in rec.approvals.values() if a.action_id == x["action"]]
            for a in mine:
                n += 1
                for v in (None, "another"):                 # an edit of the register
                    a.used_by = v
                    self.assertIs(self.told(rec, x, trust), False)
        self.assertGreater(n, 5)

    def test_late_approval_with_a_forged_consumption_is_no_approval(self):
        for rec, x, trust in self.incident("approval given after the effect"):
            self.assertEqual(list(rec.approvals.values())[-1].used_by, x["action"])
            self.assertIs(self.told(rec, x, trust), True)


class Scripts(unittest.TestCase):
    def test_tables_are_generated_from_the_archived_results(self):
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "make_tables.py")],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.count("\n**")), (0, 5), r.stderr)


if __name__ == "__main__":
    unittest.main()
