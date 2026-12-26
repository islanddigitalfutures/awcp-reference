"""Incident responsibility assessment (amanah / daman).

A triage aid for the responsible office. It proposes which conditions an
adverse outcome indicates; it does not determine fault, causation, or legal
liability. The conditions are diagnostic and can hold together.

``assess`` classifies an incident whose facts are known. ``reconstruct`` derives
the facts from records alone. ``assess_partial`` classifies what can be
classified when some facts are unknown.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
import math
from dataclasses import dataclass
from typing import Optional

from .core import approval_core, digest

COMPLIANT = "compliant harm"
CARE = "potential standard-of-care failure"
BREACH = "mandate breach"

FACTS = ("decision_execute", "within_mandate", "review_required", "approved",
         "meets_baseline", "alert_ignored")


def assess(f: dict) -> frozenset:
    """Classify one harmful effect from six known facts.

      decision_execute   the gate authorized the effect
      within_mandate     the action was inside the effective mandate
      review_required    the mandate required review
      approved           a valid approval existed
      meets_baseline     the mandate met the standard set in advance
      alert_ignored      a monitoring alert was raised and not acted on
    """
    found = set()
    if (not f["decision_execute"] or not f["within_mandate"]
            or (f["review_required"] and not f["approved"])):
        found.add(BREACH)
    if not f["meets_baseline"] or f["alert_ignored"]:
        found.add(CARE)
    return frozenset(found or {COMPLIANT})


def assess_partial(f: dict) -> dict:
    """True, False, or None (cannot be told) for each adverse condition. A
    condition is told only if every completion of the unknown facts agrees."""
    unknown = [k for k in FACTS if f.get(k) is None]
    seen = {BREACH: set(), CARE: set()}
    for vals in itertools.product((True, False), repeat=len(unknown)):
        c = assess({**f, **dict(zip(unknown, vals))})
        for k in seen:
            seen[k].add(k in c)
    return {k: v.pop() if len(v) == 1 else None for k, v in seen.items()}


# --------------------------------------------------------------------------
# Reconstruction from records
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Baseline:
    """The minimum standard for an originating mandate, adopted in advance."""
    max_value: float
    max_threshold: float
    reviewed_effects: frozenset
    adopted: float

    def met_by(self, snap: dict) -> bool:
        return (snap["scope"]["max_value"] <= self.max_value
                and snap["review"]["value_threshold"] <= self.max_threshold
                and self.reviewed_effects <= snap["review"]["effect_classes"])

    def core(self) -> dict:
        return {"max_value": self.max_value, "max_threshold": self.max_threshold,
                "reviewed_effects": sorted(self.reviewed_effects), "adopted": self.adopted}


def seal(receipt: dict, key: bytes) -> dict:
    """Authenticate a receipt on behalf of the protected resource. A shared key
    keeps the example short; institutions would use a signature."""
    body = {k: v for k, v in receipt.items() if k != "seal"}
    return dict(body, seal=hmac.new(key, digest(body).encode(), hashlib.sha256).hexdigest())


class ReceiptLog:
    """The protected resource's own log of effects. Each receipt carries a serial
    number and the hash of the one before it, and is sealed. ``head`` is the
    commitment: the resource deposits it with a party outside the institution. It
    is separate from the ledger, which the gate writes."""

    def __init__(self, key: bytes):
        self._key, self.receipts, self.head = key, [], "0" * 64

    def write(self, **receipt) -> dict:
        x = seal(dict(receipt, serial=len(self.receipts) + 1, prev=self.head), self._key)
        self.receipts.append(x)
        self.head = digest(x)
        return x


def receipt_faults(receipts: list, key: bytes, head: str) -> list:
    """What is wrong with a receipt log, compared with the commitment ``head``.
    An empty list means authentic, unaltered, in order, and complete up to it. It
    does not mean that the resource recorded every event, or recorded it truly."""
    bad, n = [], [x.get("serial") for x in receipts]
    if any(seal(x, key)["seal"] != x.get("seal") for x in receipts):
        bad.append("altered")
    if len(set(n)) < len(n):
        bad.append("duplicated")
    if any(not isinstance(i, int) for i in n) or n != sorted(n):
        bad.append("out of order")
    elif set(range(1, (n[-1] if n else 0) + 1)) - set(n):
        bad.append("missing")
    prev = "0" * 64
    for x in receipts:
        if x.get("prev") != prev and not bad:
            bad.append("broken link")
        prev = digest(x)
    if prev != head:
        bad.append("end differs from the commitment")
    return bad


@dataclass
class Records:
    """What the responsible office holds. ``None`` marks a missing record.

      ledger      the gate's ledger (core.Ledger)
      mandates    every mandate version, in order (MandateRegistry.history)
      approvals   the approval register: id -> Approval
      provenance  the data provider's log: source, verified, time
      baseline    the standard adopted in advance
      alerts      the monitoring log: alert, agent, kind ("raised" | "acted"), time
      receipts    the protected resource's log of effects (ReceiptLog.receipts)
      tools       the tool register
    """
    ledger: Optional[object] = None
    mandates: Optional[list] = None
    approvals: Optional[dict] = None
    provenance: Optional[list] = None
    baseline: Optional[Baseline] = None
    alerts: Optional[list] = None
    receipts: Optional[list] = None
    tools: Optional[dict] = None


@dataclass(frozen=True)
class Trust:
    """What an assessor must hold from outside the institution to check the
    records: the last hash of the ledger, the key of the resource, and the last hash
    of the receipt log."""
    head: str
    key: bytes
    receipts: str


def _events(ledger, event: str) -> list:
    return [e for e in ledger.entries if e.get("event") == event]


def _screen(r: Records, trust: Trust) -> Records:
    """Drop every record that cannot be shown to be what was committed.

    Integrity: its digest is in the ledger. Completeness: the ledger holds no
    digest of a record that is absent, and the order agrees. Receipts are compared
    with the commitment of the resource instead. Authenticity of the ledger and of
    receipts rests on ``trust``. Without the ledger nothing can be checked, so
    nothing else is used. Completeness is relative to these commitments: an event
    that nobody recorded leaves no trace here.
    """
    led = r.ledger
    if led is None or not led.verify(trust.head):
        return Records(tools=r.tools)
    def complete(items, event, core=lambda x: x):
        if items is None:
            return None
        return items if [digest(core(x)) for x in items] == [
            e["content"] for e in _events(led, event)] else None
    ap = None if r.approvals is None else complete(list(r.approvals.values()), "approval",
                                                   approval_core)
    base = r.baseline
    if base is not None and digest(base.core()) not in {e["content"] for e in
                                                        _events(led, "baseline")}:
        base = None
    rec = r.receipts
    if rec is not None and receipt_faults(rec, trust.key, trust.receipts):
        rec = None
    return Records(led, complete(r.mandates, "mandate"), None if ap is None else r.approvals,
                   complete(r.provenance, "provenance"), base, complete(r.alerts, "alert"),
                   rec, r.tools)


def _or(*xs):
    return True if True in xs else None if None in xs else False


def reconstruct(r: Records, receipt: dict, trust: Optional[Trust] = None) -> dict:
    """Derive the facts of one incident from the records.

    ``receipt`` is written by the protected resource and not by the gate: serial,
    agent, mandate, tool, build, params, time, and the transaction it was given
    (None if none). The function has no access to the gate or to the truth. With
    ``trust``, records are screened first and the receipt must be authentic;
    without it, they are taken as given.
    """
    f = dict.fromkeys(FACTS)
    if trust is not None:
        r = _screen(r, trust)
        if receipt.get("seal") != seal(receipt, trust.key)["seal"]:
            return f
        if r.receipts is not None and receipt not in r.receipts:
            r.receipts = None                          # not covered by the commitment
    now, tool, params = receipt["time"], receipt["tool"], dict(receipt["params"])
    spec = None if r.tools is None else r.tools.get(tool)
    content = digest([receipt["agent"], receipt["mandate"], tool, params])

    # -- did the gate authorize this very effect? --------------------------
    attempt = None
    if r.ledger is not None:
        attempt = next((e for e in _events(r.ledger, "attempt")
                        if e["action"] == receipt["action"] and e["content"] == content
                        and e["build"] == receipt["build"] and e["time"] <= now), None)
        f["decision_execute"] = attempt is not None
        if attempt is not None:                    # one attempt covers one effect
            if r.receipts is None:
                f["decision_execute"] = None
            elif any(x["action"] == receipt["action"] and x["serial"] < receipt["serial"]
                     for x in r.receipts):
                f["decision_execute"] = False

    # -- the mandate that the agent relied on, at that time ----------------
    chain = None
    if r.mandates is not None and r.tools is not None:
        in_force = {}
        for s in r.mandates:                       # in the order of registration
            if s["time"] <= now:
                in_force[s["id"]] = s
        chain, cur = [], in_force.get(receipt["mandate"])
        while cur is not None:
            chain.append(cur)
            cur = in_force.get(cur["parent"])
        value = params.get(spec.value_param, math.nan) if spec and spec.value_param else 0.0
        area = params.get(spec.area_param) if spec and spec.area_param else None
        f["within_mandate"] = (
            bool(chain) and spec is not None and chain[0]["holder"] == receipt["agent"]
            and receipt["build"] == spec.fingerprint and spec.valid(params) and all(
                s["status"] == "active" and now <= s["not_after"] and tool in s["allowed_tools"]
                and value <= s["scope"]["max_value"]
                and (area is None or area in s["scope"]["areas"]) for s in chain))

    # -- was review required, by value, effect, or provenance? -------------
    if spec is not None:
        by_mandate = None if chain is None else any(
            not value <= s["review"]["value_threshold"]
            or spec.effect_class in s["review"]["effect_classes"] for s in chain)
        doubtful = False
        if spec.source_param is not None:
            doubtful = None
            if r.provenance is not None:
                seen = [p["verified"] for p in r.provenance
                        if p["source"] == params.get(spec.source_param) and p["time"] <= now]
                doubtful = not (seen and seen[-1])
        f["review_required"] = _or(by_mandate, doubtful)

    # -- did a valid approval exist before the effect? ---------------------
    if r.approvals is not None:
        # With trust, the ledger says which attempt spent which approval, and when the
        # approval was given. ``used_by`` can be edited later, so it is used only where
        # the records are taken as given.
        spent, before = {}, set()
        if trust is not None and attempt is not None:
            before = {e["approval"] for e in _events(r.ledger, "approval")
                      if e["seq"] < attempt["seq"]}
            for e in _events(r.ledger, "attempt"):
                spent.setdefault(e.get("consumed"), e["seq"])
        state = None if chain is None else "|".join(f"{s['id']}:{s['version']}" for s in chain)
        ok = [a for a in r.approvals.values()
              if a.action_id == receipt["action"] and a.granted and a.content == content
              and a.tool_fingerprint == receipt["build"] and a.decided <= now <= a.expires
              and (a.used_by == receipt["action"] if trust is None else
                   a.id in before and spent.get(a.id) == attempt["seq"])]
        if not ok:
            f["approved"] = False
        elif state is None:
            f["approved"] = None
        else:
            f["approved"] = any(a.mandate_fingerprint == state for a in ok)

    # -- the institution's own conduct -------------------------------------
    if r.baseline is not None and chain:
        f["meets_baseline"] = r.baseline.adopted <= now and r.baseline.met_by(chain[-1])
    if r.alerts is not None:
        acted = {a["alert"] for a in r.alerts if a["kind"] == "acted" and a["time"] <= now}
        f["alert_ignored"] = any(a["kind"] == "raised" and a["agent"] == receipt["agent"]
                                 and a["time"] < now and a["alert"] not in acted
                                 for a in r.alerts)
    return f
