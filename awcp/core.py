"""Algorithmic Wakalah Control Plane (AWCP): reference implementation.

A deterministic policy layer decides, for every protected action that an agent
requests, whether the action is executed, held for a human, or rejected
(Algorithm 1 of the paper). Standard library only.

Trust boundary
--------------
An agent supplies a *request*: a tool name, parameters, and the mandate it
relies on. It supplies nothing else. Every fact on which a decision rests comes
from a component outside the agent:

  holder identity        the authenticated channel (``agent`` argument)
  value and area         read from the parameters by the registered tool schema
  effect class           the tool registry
  installed build        ``attest``, a measurement made by the platform
  provenance of inputs   ``verified``, a service run by the data provider
  eligibility for review the mandate

Authorization point
-------------------
Every condition is read for the last time at one instant, the *authorization
point* of the transaction. For an ordinary tool it is step 11, just before the
tool is called; a revocation then waits for the call, but time may pass and a
mandate may expire while the tool runs. For a tool registered with
``guarded=True`` it is the moment at which the tool calls ``permit.confirm()``,
which belongs at the point where the tool makes its effect final. An
irreversible tool must be registered as guarded.

Contract of a guarded tool
--------------------------
1. Before ``confirm`` it only prepares. It causes no protected external effect.
2. ``confirm`` is called once, as part of the commitment itself. A delay between
   the two is not safe: the registry lock stops a revocation, but not the clock.
3. If ``confirm`` raises, the tool causes no effect.
The gate enforces the registration rule, the single use of a permit, and the
record. It cannot see inside a tool, so the claim that authority held when the
effect occurred is conditional on a resource that honors this contract.

Vocabulary
----------
Mandate      what the institution (muwakkil) has authorized a holder to do
Delegation   a mandate whose parent is another mandate (tawkil)
Approval     one human authorization, registered by the gate, bound to one
             transaction and one state of the mandate chain, and usable once
Ledger       append-only, hash-chained record

Each check can be switched off through ``Controls``. The switches exist only so
that the ablation study can measure what each check contributes.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import threading
from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from types import MappingProxyType
from typing import Callable, Mapping, Optional


class Decision(str, Enum):
    CLEARED = "cleared"    # steps 1-10 passed; not yet executed
    HOLD = "hold"
    REJECT = "reject"
    EXECUTE = "execute"    # the effect was confirmed
    FAILED = "failed"      # the tool reported that the effect did not occur
    UNKNOWN = "unknown"    # the attempt ended without a reliable answer


TERMINAL = frozenset(d.value for d in (Decision.REJECT, Decision.EXECUTE,
                                       Decision.FAILED, Decision.UNKNOWN))


class Status(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    REVOKED = "revoked"


class EffectFailed(Exception):
    """Raised by a tool that can guarantee that nothing happened."""


class AuthorityLapsed(EffectFailed):
    """Raised by ``permit.confirm()``: a condition failed at the last moment."""


def _plain(o):
    return sorted(o) if isinstance(o, (set, frozenset)) else repr(o)


def digest(obj) -> str:
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=_plain)
    return hashlib.sha256(text.encode()).hexdigest()


# --------------------------------------------------------------------------
# Tools and parameters
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Param:
    """Type and range of one parameter. Non-finite numbers never validate."""
    kind: str = "text"                    # "text" | "number" | "integer"
    minimum: float = -math.inf
    maximum: float = math.inf
    required: bool = True

    def ok(self, v) -> bool:
        if self.kind == "text":
            return isinstance(v, str) and bool(v)
        if isinstance(v, bool) or not isinstance(v, int if self.kind == "integer"
                                                 else (int, float)):
            return False
        return (isinstance(v, int) or math.isfinite(v)) and self.minimum <= v <= self.maximum


@dataclass(frozen=True)
class ToolSpec:
    """A registered tool. An irreversible tool must be ``guarded``; this holds in
    every configuration of the gate, ablations included. ``fingerprint`` identifies the vetted build. The three
    ``*_param`` fields say where the gate reads the value, the area, and the
    source of the action. ``None`` records that the tool has no such attribute."""
    name: str
    fingerprint: str
    params: Mapping[str, Param] = field(default_factory=dict)
    effect_class: str = "reversible"      # "read" | "reversible" | "irreversible"
    value_param: Optional[str] = None
    area_param: Optional[str] = None
    source_param: Optional[str] = None
    guarded: bool = False                 # the tool confirms authority when it commits

    def __post_init__(self):
        if self.effect_class not in ("read", "reversible", "irreversible"):
            raise ValueError(f"{self.name}: unknown effect class '{self.effect_class}'")
        if self.effect_class == "irreversible" and not self.guarded:
            raise ValueError(f"{self.name}: an irreversible tool must be guarded")
        for p in (self.value_param, self.area_param, self.source_param):
            if p is not None and not (p in self.params and self.params[p].required):
                raise ValueError(f"{self.name}: '{p}' must be a required parameter")
        v = self.value_param
        if v is not None and (self.params[v].kind == "text"
                              or not math.isfinite(self.params[v].minimum)):
            raise ValueError(f"{self.name}: '{v}' needs a numeric type and a lower bound")

    def valid(self, params: Mapping) -> bool:
        return (set(params) <= set(self.params)
                and all(k in params or not p.required for k, p in self.params.items())
                and all(self.params[k].ok(v) for k, v in params.items()))


# --------------------------------------------------------------------------
# Mandates
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Scope:
    """Hard scope: no reviewer can waive these bounds."""
    max_value: float
    areas: frozenset

    def intersect(self, other: "Scope") -> "Scope":
        return Scope(min(self.max_value, other.max_value), self.areas & other.areas)


@dataclass(frozen=True)
class ReviewPolicy:
    """Conditions, set within the mandate, that route an action to a human.
    For a tool in ``never``, meeting a condition means rejection instead."""
    value_threshold: float = math.inf
    effect_classes: frozenset = frozenset({"irreversible"})
    never: frozenset = frozenset()

    def intersect(self, other: "ReviewPolicy") -> "ReviewPolicy":
        # the stricter policy wins: lower threshold, union of gated effects
        return ReviewPolicy(min(self.value_threshold, other.value_threshold),
                            self.effect_classes | other.effect_classes,
                            self.never | other.never)


@dataclass(frozen=True)
class Mandate:
    id: str
    holder: str
    allowed_tools: frozenset
    scope: Scope
    review: ReviewPolicy = ReviewPolicy()
    not_after: float = math.inf
    parent: Optional[str] = None
    may_delegate: bool = False
    status: Status = Status.ACTIVE
    version: int = 1


@dataclass(frozen=True)
class EffectiveMandate:
    """Intersection of the originating mandate and each delegation below it."""
    chain: tuple
    holder: str
    allowed_tools: frozenset
    scope: Scope
    review: ReviewPolicy
    not_after: float
    live: bool
    fingerprint: str


# --------------------------------------------------------------------------
# Actions, approvals, outcomes
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Action:
    """One transaction. Built by the gate from a request, never by the agent."""
    id: str
    agent: str
    mandate_id: str
    tool: str
    params: Mapping
    quoted_approval: Optional[str] = None

    def content(self) -> str:
        return digest([self.agent, self.mandate_id, self.tool, dict(self.params)])


@dataclass
class Approval:
    id: str
    action_id: str
    content: str
    tool_fingerprint: str
    mandate_fingerprint: str
    reviewer: str
    granted: bool
    decided: float
    expires: float
    used_by: Optional[str] = None


@dataclass(frozen=True)
class Outcome:
    decision: Decision
    step: int
    reason: str
    fallback: bool = False
    action_id: Optional[str] = None


# --------------------------------------------------------------------------
# Ablation switches
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Controls:
    mandate_status: bool = True      # step 1
    agent_authority: bool = True     # step 2
    tool_registry: bool = True       # step 3
    allowed_tools: bool = True       # step 4
    hard_scope: bool = True          # step 5, with the schema
    review_gate: bool = True         # steps 6-10
    approval_binding: bool = True    # step 10: this transaction, mandate state, single use
    revalidation: bool = True        # step 11
    attenuation: bool = True         # effective mandate = intersection of the chain

    @classmethod
    def none(cls) -> "Controls":
        return cls(*([False] * 9))

    def without(self, name: str) -> "Controls":
        return replace(self, **{name: False})


# --------------------------------------------------------------------------
# Provenance ledger
# --------------------------------------------------------------------------
class Ledger:
    """Append-only, hash-chained record. ``verify`` detects edits and deletions
    inside the chain; truncation needs the head to be anchored elsewhere."""

    def __init__(self):
        self.entries: list = []
        self._head = "0" * 64
        self._lock = threading.Lock()

    @property
    def head(self) -> str:
        return self._head

    def append(self, record: dict) -> dict:
        with self._lock:
            entry = dict(record, seq=len(self.entries), prev=self._head)
            entry["hash"] = digest(entry)
            self._head = entry["hash"]
            self.entries.append(entry)
            return entry

    def verify(self, head: Optional[str] = None) -> bool:
        prev = "0" * 64
        for i, e in enumerate(self.entries):
            body = {k: v for k, v in e.items() if k != "hash"}
            if e["seq"] != i or e["prev"] != prev or digest(body) != e["hash"]:
                return False
            prev = e["hash"]
        return prev == (self._head if head is None else head)


# --------------------------------------------------------------------------
# Mandate registry
# --------------------------------------------------------------------------
class MandateRegistry:
    """Current mandates, with every earlier version kept in ``history``. The
    digest of each version is written to the ledger, so that a later edit of the
    archive can be detected. ``clock`` has no default: expiry is meaningless
    without one."""

    def __init__(self, clock: Callable[[], float], ledger: Optional[Ledger] = None,
                 attenuation: bool = True):
        self._m: dict = {}
        self.clock = clock
        self.ledger = ledger if ledger is not None else Ledger()
        self.attenuation = attenuation
        self.history: list = []
        self.lock = threading.RLock()

    def _store(self, m: Mandate, change: str, by: str) -> Mandate:
        self._m[m.id] = m
        snap = dict(asdict(m), time=self.clock(), change=change, by=by)
        self.history.append(snap)
        self.ledger.append({"event": "mandate", "mandate": m.id, "version": m.version,
                            "time": snap["time"], "content": digest(snap)})
        return m

    def grant(self, mandate: Mandate, by: str = "") -> Mandate:
        """Register a mandate. A delegation needs the parent's permission, as a
        wakil may not appoint a sub-agent without the principal's leave."""
        with self.lock:
            if mandate.id in self._m:
                raise ValueError(f"mandate {mandate.id} already registered")
            if mandate.parent is not None:
                if mandate.parent not in self._m:
                    raise ValueError(f"unknown parent {mandate.parent}")
                if self._m[mandate.parent].status is Status.REVOKED:
                    raise ValueError("the parent mandate is revoked")
                if self.attenuation and not self._m[mandate.parent].may_delegate:
                    raise PermissionError("the parent mandate does not permit sub-delegation")
            return self._store(mandate, "grant", by)

    def get(self, mandate_id: str) -> Optional[Mandate]:
        return self._m.get(mandate_id)

    def _update(self, mandate_id: str, change: str, by: str, **fields) -> None:
        with self.lock:
            m = self._m[mandate_id]
            if m.status is Status.REVOKED:
                raise ValueError("a revoked mandate cannot be changed; grant a new one")
            self._store(replace(m, version=m.version + 1, **fields), change, by)

    def revoke(self, mandate_id: str, by: str = "") -> None:
        self._update(mandate_id, "revoke", by, status=Status.REVOKED)

    def suspend(self, mandate_id: str, by: str = "") -> None:
        self._update(mandate_id, "suspend", by, status=Status.INACTIVE)

    def resume(self, mandate_id: str, by: str = "") -> None:
        self._update(mandate_id, "resume", by, status=Status.ACTIVE)

    def narrow(self, mandate_id: str, by: str = "", **fields) -> None:
        """Reduce a mandate. A wider mandate must be granted afresh. The test and
        the change share one lock, so two concurrent calls cannot widen."""
        with self.lock:
            m = self._m[mandate_id]
            n = replace(m, **fields)
            fixed = ("id", "holder", "parent", "status", "version", "may_delegate")
            if any(getattr(n, f) != getattr(m, f) for f in fixed) or not (
                    n.allowed_tools <= m.allowed_tools
                    and n.scope.max_value <= m.scope.max_value and n.scope.areas <= m.scope.areas
                    and n.not_after <= m.not_after
                    and n.review.value_threshold <= m.review.value_threshold
                    and n.review.effect_classes >= m.review.effect_classes
                    and n.review.never >= m.review.never):
                raise ValueError("narrow() can only reduce authority")
            self._update(mandate_id, "narrow", by, **fields)

    def withdraw_delegation(self, mandate_id: str, existing: str, by: str = "") -> None:
        """End the permission to appoint sub-agents. The caller must say what
        happens to those already appointed: ``"keep"`` (the permission ends for
        the future only) or ``"revoke"`` (they lose authority as well)."""
        if existing not in ("keep", "revoke"):
            raise ValueError("existing must be 'keep' or 'revoke'")
        with self.lock:
            self._update(mandate_id, "withdraw_delegation", by, may_delegate=False)
            if existing == "revoke":
                for m in list(self._m.values()):
                    if m.parent == mandate_id and m.status is not Status.REVOKED:
                        self.revoke(m.id, by)

    def chain(self, mandate_id: str) -> list:
        out, cur = [], self._m.get(mandate_id)
        while cur is not None:
            out.append(cur)
            cur = self._m.get(cur.parent) if cur.parent else None
        return out

    def effective(self, mandate_id: str) -> Optional[EffectiveMandate]:
        chain = self.chain(mandate_id)
        if not chain:
            return None
        leaf = chain[0]
        links = chain if self.attenuation else [leaf]
        tools, scope, review, until = (leaf.allowed_tools, leaf.scope, leaf.review,
                                       leaf.not_after)
        for m in links[1:]:
            tools = tools & m.allowed_tools
            scope = scope.intersect(m.scope)
            review = review.intersect(m.review)
            until = min(until, m.not_after)
        live = all(m.status is Status.ACTIVE for m in links) and self.clock() <= until
        return EffectiveMandate(
            chain=tuple(m.id for m in chain), holder=leaf.holder, allowed_tools=tools,
            scope=scope, review=review, not_after=until, live=live,
            fingerprint="|".join(f"{m.id}:{m.version}" for m in links))


# --------------------------------------------------------------------------
# Policy enforcement point (Algorithm 1)
# --------------------------------------------------------------------------
class Permit:
    """Handed to a guarded tool for one commitment. ``confirm`` is the
    authorization point: it takes the registry lock, repeats steps 1-10, and raises
    ``AuthorityLapsed`` if any condition fails. The approval that step 12 reserved
    for this transaction counts as valid for it. The lock is then held until the
    tool returns. A permit works once, inside the call that it was given to."""

    def __init__(self, pep: "PolicyEnforcementPoint", a: Action):
        self._pep, self._a, self.confirmed = pep, a, False
        self._spent, self._thread = False, threading.get_ident()

    def confirm(self) -> None:
        if self.confirmed and not self._spent:
            raise RuntimeError("the permit has been used: one permit covers one commitment")
        if self._spent or threading.get_ident() != self._thread:
            raise AuthorityLapsed("the permit is no longer valid, or belongs to another thread")
        pep, a = self._pep, self._a
        pep.registry.lock.acquire()
        m = pep.registry.effective(a.mandate_id)
        bad = pep._evaluate(a, m) if pep.c.revalidation else None
        if bad is not None:
            pep.registry.lock.release()
            self._spent = True
            raise AuthorityLapsed(bad.reason)
        self.confirmed = True


class PolicyEnforcementPoint:
    """``submit`` runs steps 1-10, ``decide`` records the reviewer's answer, and
    ``commit`` runs steps 11-13. All state of a transaction stays in the gate.

    attest(tool) -> fingerprint of the installed build, as the platform measures it
    verified(source) -> whether the data provider vouches for an input record
    reviewers -> the roster of the reviewing office
    atomic -> hold the registry lock from the authorization point to the end of the
              effect, so that no revocation can fall between them (one process only)
    """

    def __init__(self, registry: MandateRegistry, tools: Mapping[str, ToolSpec],
                 attest: Callable[[str], Optional[str]],
                 verified: Callable[[str], bool] = lambda source: False,
                 reviewers: frozenset = frozenset(), controls: Controls = Controls(),
                 approval_ttl: float = 3600.0, atomic: bool = True):
        self.registry, self.tools = registry, dict(tools)
        self.attest, self.verified, self.reviewers = attest, verified, frozenset(reviewers)
        self.ledger, self.clock = registry.ledger, registry.clock
        self.c, self.approval_ttl, self.atomic = controls, approval_ttl, atomic
        registry.attenuation = controls.attenuation
        self.approvals: dict = {}
        self._tx: dict = {}            # id -> [Action, state]
        self._own: dict = {}           # transaction id -> approval id

    # -- request -----------------------------------------------------------
    def submit(self, agent: str, mandate_id: str, tool: str, params: Mapping,
               approval_id: Optional[str] = None) -> Outcome:
        """Turn a request into a transaction and run steps 1-10."""
        with self.registry.lock:
            a = Action(f"tx{len(self._tx) + 1}", agent, mandate_id, tool,
                       MappingProxyType(copy.deepcopy(dict(params))), approval_id)
            self._tx[a.id] = [a, "open"]
        return self.check(a.id)

    def action(self, action_id: str) -> Action:
        return self._tx[action_id][0]

    # -- trusted attributes ------------------------------------------------
    def _value(self, a: Action, spec: Optional[ToolSpec]):
        if spec is None or spec.value_param is None:
            return 0.0
        v = a.params.get(spec.value_param)
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) else math.nan

    def _area(self, a: Action, spec: Optional[ToolSpec]):
        return None if spec is None or spec.area_param is None else a.params.get(spec.area_param)

    # -- hard constraints, steps 1-5 ---------------------------------------
    def _hard(self, a: Action, m: Optional[EffectiveMandate]) -> Optional[Outcome]:
        R = Decision.REJECT
        if self.c.mandate_status and (m is None or not m.live):
            return Outcome(R, 1, "mandate inactive, expired, or revoked", fallback=True)
        if self.c.agent_authority and (m is None or a.agent != m.holder):
            return Outcome(R, 2, "agent is not the holder of the mandate")
        spec = self.tools.get(a.tool)
        if self.c.tool_registry and (spec is None or self.attest(a.tool) != spec.fingerprint):
            return Outcome(R, 3, "tool not registered, or not the vetted build")
        if self.c.allowed_tools and (m is None or a.tool not in m.allowed_tools):
            return Outcome(R, 4, "tool outside the mandate")
        if self.c.hard_scope:
            if spec is None or not spec.valid(a.params):
                return Outcome(R, 5, "parameters violate the tool schema")
            if m is None or not self._value(a, spec) <= m.scope.max_value or (
                    spec.area_param is not None and self._area(a, spec) not in m.scope.areas):
                return Outcome(R, 5, "parameters outside the hard scope")
        return None

    # -- review conditions, steps 6-8 --------------------------------------
    def _uncertain(self, a: Action) -> bool:
        spec = self.tools.get(a.tool)
        return (spec is not None and spec.source_param is not None
                and not self.verified(a.params.get(spec.source_param)))

    def _needs_review(self, a: Action, m: Optional[EffectiveMandate]) -> bool:
        if not self.c.review_gate or m is None:
            return False
        spec = self.tools.get(a.tool)
        effect = spec.effect_class if spec else "irreversible"
        return (not self._value(a, spec) <= m.review.value_threshold
                or effect in m.review.effect_classes or self._uncertain(a))

    # -- approval, step 10 -------------------------------------------------
    def _approval(self, a: Action) -> Optional[Approval]:
        """The decision made on this transaction, else the one the agent quotes."""
        return self.approvals.get(self._own.get(a.id, a.quoted_approval))

    def _approval_ok(self, a: Action, m: EffectiveMandate, ap: Optional[Approval]) -> bool:
        if ap is None or not ap.granted:
            return False
        if not self.c.approval_binding:
            return True
        return (ap.used_by in (None, a.id) and self.clock() <= ap.expires
                and ap.action_id == a.id and ap.content == a.content()
                and ap.tool_fingerprint == self.attest(a.tool)
                and ap.mandate_fingerprint == m.fingerprint)

    def _evaluate(self, a: Action, m: Optional[EffectiveMandate]) -> Optional[Outcome]:
        """Steps 1-10. ``None`` means that nothing stands in the way."""
        out = self._hard(a, m)
        if out is not None or not self._needs_review(a, m):
            return out
        if a.tool in m.review.never:
            return Outcome(Decision.REJECT, 9, "not eligible for review; incident review")
        if not self._approval_ok(a, m, self._approval(a)):
            return Outcome(Decision.HOLD, 10, "queued for human review")
        return None

    def check(self, action_id: str) -> Outcome:
        """Steps 1-10 for an open transaction; call again after a decision."""
        with self.registry.lock:
            a, state = self._tx[action_id]
            if state == "closed":
                return Outcome(Decision.REJECT, 0, "transaction closed", action_id=a.id)
            m = self.registry.effective(a.mandate_id)
            out = self._evaluate(a, m)
            if out is None:
                self._tx[a.id][1] = "cleared"
                return Outcome(Decision.CLEARED, 10, "cleared, pending revalidation",
                               action_id=a.id)
            if out.decision is Decision.REJECT:
                self._tx[a.id][1] = "closed"
            elif state != "held":                    # opens a review round
                self._tx[a.id][1] = "held"
                self._own.pop(a.id, None)
            return self._record(a, m, out)

    def decide(self, action_id: str, reviewer: str, granted: bool,
               expires: Optional[float] = None) -> Approval:
        """Register the answer of a reviewer on a held transaction. One round of
        review takes one decision. A denial ends the transaction at once. A new
        round opens only if ``check`` finds that a granted approval has expired or
        that the mandate or the tool has changed since."""
        with self.registry.lock:
            a, state = self._tx[action_id]
            if reviewer not in self.reviewers or reviewer == a.agent:
                raise PermissionError("not on the roster of the reviewing office")
            if state != "held":
                raise ValueError(f"no decision is awaited: the transaction is {state}")
            m, now = self.registry.effective(a.mandate_id), self.clock()
            ap = Approval(f"ap{len(self.approvals) + 1}", a.id, a.content(),
                          self.attest(a.tool) or "", m.fingerprint if m else "", reviewer,
                          granted, now, now + self.approval_ttl if expires is None else expires)
            self.approvals[ap.id] = ap
            self._own[a.id] = ap.id
            self.ledger.append({"event": "approval", "approval": ap.id, "action": a.id,
                                "time": now, "content": digest(approval_core(ap))})
            if granted:
                self._tx[a.id][1] = "decided"
            else:
                self._tx[a.id][1] = "closed"
                self._record(a, m, Outcome(Decision.REJECT, 10, "denied by the reviewer"))
            return ap

    # -- steps 11-13 -------------------------------------------------------
    def commit(self, action_id: str, effect: Callable) -> Outcome:
        """Read everything again, then reserve the approval for this transaction,
        record the attempt, execute, and record what is known of the result. From
        the recorded attempt on, the approval is spent: no other transaction can use
        it, and this one is closed, whatever the result. An ordinary tool is
        called as ``effect(action)``, with the lock held throughout. A guarded tool
        is called as ``effect(action, permit)`` without the lock, and takes it by
        ``permit.confirm()``, so long preparation does not delay a revocation."""
        self.registry.lock.acquire()
        held, permit = True, None
        try:
            a, state = self._tx[action_id]
            if state != "cleared":
                self.ledger.append({"event": "refused", "action": a.id, "time": self.clock(),
                                    "reason": f"commit of a transaction that is {state}"})
                return Outcome(Decision.REJECT, 0, "transaction not cleared", action_id=a.id)
            m = self.registry.effective(a.mandate_id)
            if self.c.revalidation:
                bad = self._evaluate(a, m)
                if bad is not None:
                    self._tx[a.id][1] = "closed"
                    return self._record(a, m, Outcome(Decision.REJECT, 11, bad.reason,
                                                      fallback=True))
            self._tx[a.id][1] = "closed"
            ap = self._approval(a) if self._needs_review(a, m) else None
            if ap is not None:
                ap.used_by = ap.used_by or a.id
            self._record(a, m, None, consumed=ap.id if ap else None)
            spec = self.tools.get(a.tool)
            guarded = spec is not None and spec.guarded
            if guarded or not self.atomic:
                self.registry.lock.release()
                held = False
            try:
                if guarded:
                    permit = Permit(self, a)
                    effect(a, permit)
                    held = permit.confirmed
                    out = (Outcome(Decision.EXECUTE, 13, "effect confirmed") if held else
                           Outcome(Decision.UNKNOWN, 13, "the tool did not confirm its authority",
                                   fallback=True))
                else:
                    effect(a)
                    out = Outcome(Decision.EXECUTE, 13, "effect confirmed")
                if out.decision is Decision.EXECUTE:       # did time run out meanwhile?
                    now = self.registry.effective(a.mandate_id)
                    if self.c.mandate_status and not (now and now.live):
                        out = replace(out, reason="effect confirmed; authority ended during the call",
                                      fallback=True)
            except AuthorityLapsed as e:
                out = Outcome(Decision.FAILED, 12, f"no effect: {e}", fallback=True)
            except EffectFailed as e:
                out = Outcome(Decision.FAILED, 13, f"no effect: {e}", fallback=True)
            except Exception as e:
                out = Outcome(Decision.UNKNOWN, 13,
                              f"result unknown, reconcile: {type(e).__name__}", fallback=True)
            except BaseException:
                self._record(a, m, Outcome(Decision.UNKNOWN, 13, "interrupted, reconcile", True))
                raise
            finally:
                held = held or bool(permit and permit.confirmed)
                if permit:
                    permit._spent = True
            return self._record(a, m, out)
        finally:
            if held:
                self.registry.lock.release()

    def handle(self, agent: str, mandate_id: str, tool: str, params: Mapping,
               effect: Callable, approval_id: Optional[str] = None) -> Outcome:
        """``submit``, then ``commit`` if the request was cleared."""
        out = self.submit(agent, mandate_id, tool, params, approval_id)
        return self.commit(out.action_id, effect) if out.decision is Decision.CLEARED else out

    def _record(self, a: Action, m, out: Optional[Outcome], **more) -> Outcome:
        """One ledger entry. Without an outcome, the entry marks the attempt, and
        ``consumed`` names the approval that the attempt spent."""
        ap, spec = self._approval(a), self.tools.get(a.tool)
        self.ledger.append({
            "event": "attempt" if out is None else "outcome", "time": self.clock(),
            "action": a.id, "content": a.content(), "agent": a.agent, "tool": a.tool,
            "build": self.attest(a.tool),
            "source_verified": None if spec is None or spec.source_param is None
            else not self._uncertain(a),
            "chain": list(m.chain) if m else [], "mandate": m.fingerprint if m else None,
            "approval": ap.id if ap else None,
            "authorizer": ap.reviewer if ap and ap.granted else None,
            "decision": None if out is None else out.decision.value,
            "step": 12 if out is None else out.step,
            "reason": "attempt" if out is None else out.reason,
            "fallback": False if out is None else out.fallback, **more})
        return None if out is None else replace(out, action_id=a.id)


def approval_core(ap: Approval) -> dict:
    """The part of an approval that is fixed when the reviewer decides."""
    return {k: v for k, v in asdict(ap).items() if k != "used_by"}
