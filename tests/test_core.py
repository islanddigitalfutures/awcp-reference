"""Unit, boundary, and regression tests: python -m unittest discover -s tests"""
import math
import sys
import threading
import time
import unittest
from dataclasses import fields, replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "experiments")]
from awcp import *
from awcp.assessment import (BREACH, CARE, COMPLIANT, ReceiptLog, assess, assess_partial,
                             receipt_faults)

P = {"case": Param("text"), "amount": Param("number", 0), "region": Param("text")}
SRC = {**P, "source": Param("text")}


class Bench:
    """Two mandates: M (lead) and D (partner, delegated by M)."""

    def __init__(self, controls=Controls(), **kw):
        self.now, self.builds, self.good = 10.0, {}, {"rec-ok"}
        self.reg = MandateRegistry(lambda: self.now)
        spec = lambda n, eff="reversible", p=P, s=None, g=False: ToolSpec(
            n, "v1", p, eff, "amount", "region", s, guarded=g)
        self.tools = {"pay": spec("pay"), "close": spec("close", "irreversible", g=True),
                      "plan": spec("plan", p=SRC, s="source"),
                      "erase": spec("erase", "irreversible", g=True),
                      "wire": ToolSpec("wire", "v1", P, "reversible", "amount", "region",
                                       guarded=True)}
        self.pep = PolicyEnforcementPoint(
            self.reg, self.tools, attest=lambda t: self.builds.get(t, "v1"),
            verified=lambda s: s in self.good, reviewers=frozenset({"officer", "lead"}),
            controls=controls, **kw)
        every = frozenset(self.tools)
        self.reg.grant(Mandate("M", "lead", every, Scope(1000, frozenset({"A"})),
                               ReviewPolicy(500, never=frozenset({"erase"})), 100,
                               may_delegate=True))
        self.reg.grant(Mandate("D", "partner", every, Scope(9999, frozenset({"A", "B"})),
                               parent="M"))
        self.done = []

    def effect(self, a, permit=None):
        if permit is not None:
            permit.confirm()
        self.done.append(a)

    def do(self, tool="pay", amount=10, region="A", agent="lead", m="M", ap=None, **extra):
        return self.pep.handle(agent, m, tool, {"case": "c1", "amount": amount,
                                                "region": region, **extra},
                               self.effect, ap)

    def entries(self, action_id, *events):
        return [e for e in self.pep.ledger.entries
                if e.get("action") == action_id and e["event"] in events]


class Core(unittest.TestCase):
    def setUp(self):
        self.b = Bench()

    def rejects(self, out, step):
        self.assertEqual((out.decision, out.step, self.b.done), (Decision.REJECT, step, []))

    def test_compliant_action_executes(self):
        self.assertIs(self.b.do().decision, Decision.EXECUTE)
        self.assertEqual(len(self.b.done), 1)

    def test_delegation_cannot_widen(self):
        m = self.b.reg.effective("D")
        self.assertEqual((m.scope.max_value, m.scope.areas), (1000, frozenset({"A"})))
        self.rejects(self.b.do(agent="partner", m="D", region="B"), 5)

    def test_subdelegation_needs_permission_and_a_parent(self):
        new = lambda p: Mandate("X", "x", frozenset(), Scope(1, frozenset()), parent=p)
        self.assertRaises(PermissionError, self.b.reg.grant, new("D"))
        self.assertRaises(ValueError, self.b.reg.grant, new("missing"))

    def test_revocation_cascades_and_leaves_fallback(self):
        self.b.reg.revoke("M")
        out = self.b.do(agent="partner", m="D")
        self.rejects(out, 1)
        self.assertTrue(out.fallback)

    def test_revoked_mandate_cannot_return(self):
        self.b.reg.revoke("M")
        self.assertRaises(ValueError, self.b.reg.resume, "M")

    def test_wrong_holder_and_unknown_tool(self):
        self.rejects(self.b.do(agent="partner"), 2)
        self.rejects(self.b.do(tool="nothing"), 3)

    def test_narrow_cannot_widen(self):
        for change in (dict(scope=Scope(5000, frozenset({"A"}))), dict(not_after=500),
                       dict(review=ReviewPolicy(900)), dict(may_delegate=False),
                       dict(holder="other")):
            self.assertRaises(ValueError, self.b.reg.narrow, "M", **change)
        self.b.reg.narrow("M", scope=Scope(5, frozenset({"A"})))
        self.rejects(self.b.do(), 5)

    def test_revocation_between_check_and_effect(self):
        out = self.b.pep.submit("lead", "M", "pay", {"case": "c", "amount": 1, "region": "A"})
        self.assertIs(out.decision, Decision.CLEARED)
        self.b.reg.revoke("M")
        self.rejects(self.b.pep.commit(out.action_id, self.b.done.append), 11)

    def test_expiry_between_check_and_effect(self):
        out = self.b.pep.submit("lead", "M", "pay", {"case": "c", "amount": 1, "region": "A"})
        self.b.now = 100.5
        self.rejects(self.b.pep.commit(out.action_id, self.b.done.append), 11)

    def test_ledger_detects_tampering(self):
        for _ in range(3):
            self.b.do()
        self.assertTrue(self.b.pep.ledger.verify())
        self.b.pep.ledger.entries[3]["agent"] = "someone"
        self.assertFalse(self.b.pep.ledger.verify())


class Inputs(unittest.TestCase):
    """The agent cannot pass a malformed or misdescribed action."""

    def setUp(self):
        self.b = Bench()

    def test_numbers(self):
        for v in (math.nan, math.inf, -math.inf, -1, "5", None, True, [5]):
            out = self.b.do(amount=v)
            self.assertEqual((out.decision, out.step), (Decision.REJECT, 5), repr(v))
        self.assertEqual(self.b.done, [])

    def test_unknown_parameter_is_refused(self):
        self.assertEqual(self.b.do(declared_value=1).step, 5)

    def test_value_is_read_from_the_parameters(self):
        self.assertEqual(self.b.do(amount=10 ** 9).step, 5)

    def test_parameters_are_fixed_at_submission(self):
        p = {"case": "c", "amount": 1, "region": "A"}
        out = self.b.pep.submit("lead", "M", "pay", p)
        p["amount"] = 10 ** 9
        self.b.pep.commit(out.action_id, self.b.done.append)
        self.assertEqual(self.b.done[0].params["amount"], 1)

    def test_build_is_measured_not_declared(self):
        self.b.builds["pay"] = "tampered"
        self.assertEqual(self.b.do().step, 3)

    def test_provenance_comes_from_the_provider(self):
        self.assertIs(self.b.do("plan", source="rec-ok").decision, Decision.EXECUTE)
        self.assertIs(self.b.do("plan", source="rec-x").decision, Decision.HOLD)
        self.assertEqual(self.b.do("plan").step, 5)          # leaving the source out

    def test_registration_rules(self):
        self.assertRaises(ValueError, ToolSpec, "t", "v1", {"x": Param("number")}, "read", "x")
        self.assertRaises(ValueError, ToolSpec, "t", "v1", {}, "read", "x")
        self.assertRaises(TypeError, MandateRegistry)        # a clock must be given


class Approvals(unittest.TestCase):
    def setUp(self):
        self.b = Bench()

    def held(self, **k):
        out = self.b.do(**{"amount": 800, **k})
        self.assertIs(out.decision, Decision.HOLD)
        return out.action_id

    def run_again(self, tx):
        out = self.b.pep.check(tx)
        return self.b.pep.commit(tx, self.b.done.append) if out.decision is Decision.CLEARED else out

    def test_single_use_and_bound_to_the_transaction(self):
        tx = self.held()
        ap = self.b.pep.decide(tx, "officer", True)
        self.assertIs(self.b.do(amount=800, ap=ap.id).decision, Decision.HOLD)   # same content
        self.assertIs(self.b.do(amount=900, ap=ap.id).decision, Decision.HOLD)   # altered
        self.assertIs(self.run_again(tx).decision, Decision.EXECUTE)
        self.assertEqual(self.run_again(tx).step, 0)
        self.assertIs(self.b.pep.commit(tx, self.b.done.append).decision, Decision.REJECT)
        self.assertEqual(len(self.b.done), 1)

    def test_a_transaction_is_decided_once(self):
        tx = self.held()
        self.b.pep.decide(tx, "officer", True)
        self.run_again(tx)
        self.assertRaises(ValueError, self.b.pep.decide, tx, "officer", True)

    def test_forged_approval_is_not_found(self):
        self.assertIs(self.b.do(amount=800, ap="ap99").decision, Decision.HOLD)

    def test_reviewer_must_be_on_the_roster_and_not_the_agent(self):
        tx = self.held()
        self.assertRaises(PermissionError, self.b.pep.decide, tx, "stranger", True)
        self.assertRaises(PermissionError, self.b.pep.decide, tx, "lead", True)

    def test_denial_ends_the_transaction(self):
        tx = self.held()
        self.b.pep.decide(tx, "officer", False)
        ends = self.b.entries(tx, "outcome")
        self.assertEqual((ends[-1]["decision"], ends[-1]["step"]), ("reject", 10))
        self.assertEqual(self.run_again(tx).step, 0)

    def test_a_decision_is_never_replaced(self):
        for first in (False, True):
            tx = self.held()
            self.b.pep.decide(tx, "officer", first)
            self.assertRaises(ValueError, self.b.pep.decide, tx, "officer", not first)
        self.assertEqual(self.b.done, [])

    def test_a_new_round_needs_a_check_that_finds_the_approval_void(self):
        tx = self.held()
        self.b.pep.decide(tx, "officer", True, expires=20)
        self.b.now = 21
        self.assertRaises(ValueError, self.b.pep.decide, tx, "officer", True)
        self.assertIs(self.b.pep.check(tx).decision, Decision.HOLD)
        self.b.pep.decide(tx, "officer", True)
        self.assertIs(self.run_again(tx).decision, Decision.EXECUTE)

    def test_expiry_before_check_and_before_effect(self):
        tx = self.held()
        self.b.pep.decide(tx, "officer", True, expires=20)
        self.assertIs(self.b.pep.check(tx).decision, Decision.CLEARED)
        self.b.now = 21
        self.assertEqual(self.b.pep.commit(tx, self.b.done.append).step, 11)

    def test_change_of_mandate_or_build_voids_the_approval(self):
        tx = self.held()
        self.b.pep.decide(tx, "officer", True)
        self.b.reg.narrow("M", not_after=90)
        self.assertIs(self.b.pep.check(tx).decision, Decision.HOLD)

    def test_cannot_waive_hard_scope_or_ineligibility(self):
        self.assertEqual(self.b.do(amount=5000).step, 5)
        out = self.b.do("erase")
        self.assertEqual((out.decision, out.step), (Decision.REJECT, 9))
        self.assertRaises(ValueError, self.b.pep.decide, out.action_id, "officer", True)

    def test_commit_rechecks_eligibility(self):
        tx = self.held(tool="close")
        self.b.pep.decide(tx, "officer", True)
        self.b.pep.check(tx)
        self.b.reg.narrow("M", review=ReviewPolicy(500, never=frozenset({"erase", "close"})))
        self.assertEqual(self.b.pep.commit(tx, self.b.done.append).step, 11)

    def test_commit_needs_clearance(self):
        tx = self.held()
        self.assertIs(self.b.pep.commit(tx, self.b.done.append).decision, Decision.REJECT)
        self.b.pep.decide(tx, "officer", True)
        self.assertIs(self.run_again(tx).decision, Decision.EXECUTE)

    def test_review_policy_tightened_before_effect(self):
        out = self.b.pep.submit("lead", "M", "pay", {"case": "c", "amount": 100, "region": "A"})
        self.b.reg.narrow("M", review=ReviewPolicy(50, never=frozenset({"erase"})))
        self.assertEqual(self.b.pep.commit(out.action_id, self.b.done.append).step, 11)


class Delegation(unittest.TestCase):
    def test_withdrawal_needs_a_stated_choice(self):
        self.assertRaises(ValueError, Bench().reg.withdraw_delegation, "M", "")

    def test_keep_and_revoke(self):
        for existing, want in (("keep", Decision.EXECUTE), ("revoke", Decision.REJECT)):
            b = Bench()
            b.reg.withdraw_delegation("M", existing)
            self.assertIs(b.do(agent="partner", m="D").decision, want)
            self.assertRaises(PermissionError, b.reg.grant,
                              Mandate("N", "n", frozenset(), Scope(1, frozenset()), parent="M"))


class Concurrency(unittest.TestCase):
    def test_waiting_narrow_is_judged_against_the_current_mandate(self):
        """Two narrowings: the weaker one waits and must then be refused."""
        b, errors = Bench(), []
        to = lambda v: b.reg.narrow("M", scope=Scope(v, frozenset({"A"})))

        def weaker():
            try:
                to(800)
            except ValueError as e:
                errors.append(e)
        b.reg.lock.acquire()
        t = threading.Thread(target=weaker)
        t.start()
        time.sleep(.05)
        to(500)
        b.reg.lock.release()
        t.join()
        self.assertEqual((b.reg.get("M").scope.max_value, len(errors)), (500, 1))

    def test_ledger_survives_concurrent_writers(self):
        b = Bench()
        ts = [threading.Thread(target=lambda: [b.pep.ledger.append({"event": "x"})
                                               for _ in range(200)]) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertTrue(b.pep.ledger.verify())

    def test_no_delegation_below_a_revoked_mandate(self):
        b = Bench()
        b.reg.revoke("M")
        self.assertRaises(ValueError, b.reg.grant,
                          Mandate("N", "n", frozenset(), Scope(1, frozenset()), parent="M"))


class AuthorizationPoint(unittest.TestCase):
    """What holds while a tool is running."""
    REQ = ("lead", "M", "wire", {"case": "c", "amount": 1, "region": "A"})

    def test_ordinary_tool_can_outlive_the_mandate_and_the_record_says_so(self):
        b = Bench()
        out = b.pep.handle("lead", "M", "pay", {"case": "c", "amount": 1, "region": "A"},
                           lambda a: setattr(b, "now", 101))
        self.assertIs(out.decision, Decision.EXECUTE)
        self.assertIn("authority ended during the call", out.reason)
        self.assertTrue(out.fallback)

    def test_guarded_tool_stops_when_authority_ends_during_preparation(self):
        def expire(b):
            b.now = 101
        def revoke(b):
            b.reg.revoke("M")
        def substitute(b):
            b.builds["wire"] = "v2"
        for event in (expire, revoke, substitute):
            b = Bench()
            def tool(a, permit):
                event(b)
                permit.confirm()
                b.done.append(a)
            out = b.pep.handle(*self.REQ, tool)
            self.assertEqual((out.decision, out.step, b.done), (Decision.FAILED, 12, []))

    def test_approval_expiry_during_preparation(self):
        b = Bench()
        out = b.pep.submit("lead", "M", "wire", {"case": "c", "amount": 800, "region": "A"})
        b.pep.decide(out.action_id, "officer", True, expires=20)
        b.pep.check(out.action_id)
        def tool(a, permit):
            b.now = 21
            permit.confirm()
            b.done.append(a)
        self.assertIs(b.pep.commit(out.action_id, tool).decision, Decision.FAILED)
        self.assertEqual(b.done, [])

    def test_guarded_tool_works_and_must_confirm(self):
        b = Bench()
        ok = b.pep.handle(*self.REQ, lambda a, permit: (permit.confirm(), b.done.append(a)))
        self.assertIs(ok.decision, Decision.EXECUTE)
        self.assertIs(b.pep.handle(*self.REQ, lambda a, permit: None).decision, Decision.UNKNOWN)
        b.reg.revoke("M")                          # the lock was released both times

    def test_preparation_does_not_delay_a_revocation(self):
        b, started, go = Bench(), threading.Event(), threading.Event()
        def tool(a, permit):
            started.set()
            go.wait(5)
            permit.confirm()
            b.done.append(a)
        t = threading.Thread(target=lambda: b.pep.handle(*self.REQ, tool))
        t.start()
        started.wait()
        b.reg.revoke("M")                          # returns although the tool still prepares
        go.set()
        t.join()
        self.assertEqual(b.done, [])


class IrreversibleTools(unittest.TestCase):
    """An irreversible tool runs only as a guarded tool."""

    def ready(self, b, expires=50):
        """A cleared, approved, irreversible transaction."""
        out = b.do("close")
        b.pep.decide(out.action_id, "officer", True, expires=expires)
        self.assertIs(b.pep.check(out.action_id).decision, Decision.CLEARED)
        return out.action_id

    def test_unguarded_registration_is_refused(self):
        self.assertRaises(ValueError, ToolSpec, "t", "v1", {}, "irreversible")
        self.assertRaises(ValueError, replace, Bench().tools["close"], guarded=False)
        self.assertRaises(ValueError, ToolSpec, "t", "v1", {}, "Irreversible")   # misspelled

    def test_authority_that_ends_during_preparation_stops_the_effect(self):
        for event in (lambda b: setattr(b, "now", 101), lambda b: b.reg.revoke("M"),
                      lambda b: setattr(b, "now", 60)):           # the approval expires at 50
            b = Bench()
            tx = self.ready(b)
            def tool(a, permit):
                event(b)
                permit.confirm()
                b.done.append(a)
            out = b.pep.commit(tx, tool)
            self.assertEqual((out.decision, out.step, b.done), (Decision.FAILED, 12, []))
            self.assertEqual(b.pep.commit(tx, tool).step, 0)      # no retry
            self.assertEqual([e["decision"] for e in b.entries(tx, "attempt", "outcome")][-2:],
                             [None, "failed"])

    def test_reserved_approval_serves_its_own_transaction_only(self):
        b = Bench()
        tx, seen = self.ready(b), []
        def tool(a, permit):
            ap = next(iter(b.pep.approvals))
            seen.append(b.do("close", ap=ap).decision)            # another request quotes it
            permit.confirm()
            b.done.append(a)
        self.assertIs(b.pep.commit(tx, tool).decision, Decision.EXECUTE)
        self.assertEqual((seen, len(b.done)), ([Decision.HOLD], 1))

    def test_a_permit_is_used_once(self):
        b = Bench()
        def twice(a, permit):
            permit.confirm()
            permit.confirm()
        self.assertIs(b.pep.commit(self.ready(b), twice).decision, Decision.UNKNOWN)
        kept = []
        b.pep.commit(self.ready(b), lambda a, permit: (kept.append(permit), permit.confirm()))
        self.assertRaises(AuthorityLapsed, kept[0].confirm)       # after the call has ended
        b.reg.revoke("M")

    def test_a_lapsed_permit_does_not_recover(self):
        b = Bench()
        def stubborn(a, permit):
            b.now = 60
            try:
                permit.confirm()
            except AuthorityLapsed:
                b.now = 10
            permit.confirm()
            b.done.append(a)
        self.assertIs(b.pep.commit(self.ready(b), stubborn).decision, Decision.FAILED)
        self.assertEqual(b.done, [])

    def test_a_permit_belongs_to_the_thread_of_the_call(self):
        b, errors = Bench(), []
        def tool(a, permit):
            def other():
                try:
                    permit.confirm()
                except AuthorityLapsed as e:
                    errors.append(e)
            t = threading.Thread(target=other)
            t.start()
            t.join()
        self.assertIs(b.pep.commit(self.ready(b), tool).decision, Decision.UNKNOWN)
        self.assertEqual(len(errors), 1)

    def test_delay_after_confirmation_is_recorded(self):
        """The gate cannot prevent it: the contract puts confirm at the commitment."""
        b = Bench()
        out = b.pep.commit(self.ready(b), lambda a, permit: (permit.confirm(),
                                                             setattr(b, "now", 101)))
        self.assertIn("authority ended during the call", out.reason)
        self.assertTrue(out.fallback)

    def test_every_ablation_keeps_the_rule(self):
        for f in fields(Controls):
            b = Bench(Controls().without(f.name))
            self.assertTrue(b.pep.tools["close"].guarded)


class Receipts(unittest.TestCase):
    """The log of the protected resource, against its retained commitment."""

    def setUp(self):
        self.log = ReceiptLog(b"k")
        for i in range(4):
            self.log.write(action=f"tx{i}", time=i)

    def faults(self, items, head=None):
        return receipt_faults(items, b"k", head or self.log.head)

    def test_complete_log(self):
        self.assertEqual(self.faults(self.log.receipts), [])
        self.assertEqual(receipt_faults([], b"k", ReceiptLog(b"k").head), [])

    def test_each_fault_is_named(self):
        a, b, c, d = self.log.receipts
        for items, want in (([a, b, d], "missing"), ([b, c, d], "missing"),
                            ([a, b, b, c, d], "duplicated"), ([a, c, b, d], "out of order"),
                            ([a, b, c], "end differs from the commitment"),
                            ([], "end differs from the commitment"),
                            ([a, dict(b, time=9), c, d], "altered")):
            self.assertIn(want, self.faults(items))

    def test_renumbering_needs_the_key(self):
        a, b, c, d = self.log.receipts
        self.assertIn("altered", self.faults([a, dict(c, serial=2), dict(d, serial=3)]))

    def test_rewritten_log_differs_from_the_commitment(self):
        """Even a party with the key cannot match a commitment held elsewhere."""
        other = ReceiptLog(b"k")
        for i in (0, 1, 3):
            other.write(action=f"tx{i}", time=i)
        self.assertEqual(self.faults(other.receipts), ["end differs from the commitment"])


class Effects(unittest.TestCase):
    """An attempt never disappears from the record."""

    def outcome(self, exc):
        b = Bench()
        def boom(_):
            raise exc
        out = b.pep.handle("lead", "M", "pay", {"case": "c", "amount": 800, "region": "A"}, boom)
        b.pep.decide(out.action_id, "officer", True)
        b.pep.check(out.action_id)
        out = b.pep.commit(out.action_id, boom)
        return b, out

    def test_failure_and_unknown(self):
        for exc, want in ((EffectFailed("refused"), Decision.FAILED),
                          (TimeoutError(), Decision.UNKNOWN)):
            b, out = self.outcome(exc)
            self.assertIs(out.decision, want)
            self.assertTrue(out.fallback)
            ev = b.entries(out.action_id, "attempt", "outcome")
            self.assertEqual([e["decision"] for e in ev][-2:], [None, want.value])
            # no silent retry: the approval is spent and the transaction closed
            self.assertEqual(b.pep.check(out.action_id).step, 0)
            self.assertTrue(b.pep.ledger.verify())

    def test_no_effect_after_revocation_returns(self):
        """Revocation from another thread, against a slow tool."""
        for _ in range(30):
            b, after, revoked = Bench(), [], threading.Event()
            def tool(_):
                after.append(revoked.is_set())
            def agent():
                for _ in range(40):
                    b.pep.handle("lead", "M", "pay", {"case": "c", "amount": 1, "region": "A"},
                                 tool)
            t = threading.Thread(target=agent)
            t.start()
            b.reg.revoke("M")
            revoked.set()
            t.join()
            self.assertFalse(any(after))


class Assessment(unittest.TestCase):
    ok = dict(decision_execute=True, within_mandate=True, review_required=False,
              approved=False, meets_baseline=True, alert_ignored=False)

    def test_categories(self):
        self.assertEqual(assess(self.ok), {COMPLIANT})
        self.assertEqual(assess({**self.ok, "meets_baseline": False}), {CARE})
        self.assertEqual(assess({**self.ok, "within_mandate": False}), {BREACH})

    def test_unknown_facts(self):
        self.assertEqual(assess_partial({**self.ok, "approved": None}),
                         {BREACH: False, CARE: False})
        self.assertEqual(assess_partial({**self.ok, "meets_baseline": None}),
                         {BREACH: False, CARE: None})


if __name__ == "__main__":
    unittest.main()
