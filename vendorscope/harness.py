"""Scenario harness.

Each scenario builds a small register, runs the real pipeline, and then checks
the resulting data structures. Nothing here reads printed output: if the
scoring, the graph, the policy rules, the blast drill or the revocation state
stopped working, the harness would fail even while the console still looked
plausible.
"""

from __future__ import annotations

import os
import tempfile
from typing import Callable, Dict, List, Tuple

from . import graph, obligations, policy as policy_mod, report, revoke, scoring
from .model import inventory_from_dict, policy_from_dict

POLICY = policy_from_dict({})

SCENARIOS: List[Tuple[str, Callable[[], None]]] = []


def scenario(func: Callable[[], None]) -> Callable[[], None]:
    SCENARIOS.append((func.__name__.replace("scenario_", ""), func))
    return func


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _vendor(
    vendor_id: str,
    *,
    name: str = "",
    status: str = "active",
    contract: Dict[str, object] = None,
    access: Dict[str, object] = None,
    data: Dict[str, object] = None,
    subprocessors: List[str] = None,
    downstream: List[Dict[str, object]] = None,
) -> Dict[str, object]:
    return {
        "id": vendor_id,
        "name": name or vendor_id.replace("-", " ").title(),
        "service": "test service",
        "status": status,
        "contract": {
            "dpa_signed": True,
            "dpa_date": "2025-01-01",
            "breach_notice_hours": 24,
            "audit_rights": True,
            "subprocessors_approved": True,
            **(contract or {}),
        },
        "access": {
            "method": "sso_oauth",
            "mfa": True,
            "individual_accounts": True,
            "account_count": 2,
            "dormant_accounts": 0,
            "last_review_days": 30,
            **(access or {}),
        },
        "data": {
            "categories": ["contact"],
            "record_estimate": 1000,
            "special_personal": False,
            "cross_border": [],
            **(data or {}),
        },
        "subprocessors": subprocessors or [],
        "downstream_controllers": downstream or [],
    }


def _inventory(*vendors: Dict[str, object], **organisation: object):
    org = {"name": "Harness Organisation (Pty) Ltd"}
    org.update(organisation)
    return inventory_from_dict({"organisation": org, "vendors": list(vendors)})


def _findings(inventory, policy=POLICY):
    return policy_mod.evaluate(inventory, policy)


def _rules(inventory, policy=POLICY) -> set:
    return {finding.rule for finding in _findings(inventory, policy)}


def _score(inventory, vendor_id: str, policy=POLICY):
    for result in scoring.score_inventory(inventory, policy):
        if result.vendor_id == vendor_id:
            return result
    raise AssertionError(f"no score for {vendor_id}")


# --------------------------------------------------------------------------
# scoring and rules
# --------------------------------------------------------------------------


@scenario
def scenario_clean_register() -> None:
    inventory = _inventory(
        _vendor("clean-co", data={"categories": ["contact"], "record_estimate": 500})
    )
    result = _score(inventory, "clean-co")
    _expect(result.score < 25, f"score {result.score} should be below 25")
    _expect(result.band == "low", f"band {result.band} should be low")
    _expect(not _findings(inventory), "a clean vendor should produce no findings")


@scenario
def scenario_shared_accounts_without_mfa() -> None:
    inventory = _inventory(
        _vendor(
            "shared-co",
            access={
                "method": "support_remote_session",
                "mfa": False,
                "individual_accounts": False,
                "account_count": 3,
            },
            data={"categories": ["identity", "financial"], "record_estimate": 5000},
        )
    )
    findings = _findings(inventory)
    rules = {finding.rule for finding in findings}
    _expect({"R3", "R4"} <= rules, f"expected R3 and R4, got {sorted(rules)}")
    _expect(
        all(
            finding.priority == "P1"
            for finding in findings
            if finding.rule in ("R3", "R4")
        ),
        "financial data should push shared accounts and missing MFA to P1",
    )


@scenario
def scenario_terminated_access_still_live() -> None:
    inventory = _inventory(
        _vendor(
            "gone-co",
            status="terminated",
            access={"method": "api_key_shared", "account_count": 2},
        )
    )
    r1 = [finding for finding in _findings(inventory) if finding.rule == "R1"]
    _expect(len(r1) == 1, "a terminated vendor with live access should raise R1")
    _expect(r1[0].priority == "P1", "R1 should be P1")
    plan = revoke.build_plan(inventory, POLICY)
    keys = {item.key for item in plan}
    _expect("gone-co:revoke_access" in keys, f"plan should revoke access, got {keys}")
    _expect(plan[0].priority == "P1", "the first plan item should be P1")


@scenario
def scenario_dormant_accounts_escalate() -> None:
    plain = _inventory(
        _vendor("plain-co", access={"dormant_accounts": 1, "account_count": 2})
    )
    special = _inventory(
        _vendor(
            "special-co",
            access={"dormant_accounts": 1, "account_count": 2},
            data={"categories": ["health"], "record_estimate": 500},
        )
    )
    plain_r2 = [finding for finding in _findings(plain) if finding.rule == "R2"][0]
    special_r2 = [finding for finding in _findings(special) if finding.rule == "R2"][0]
    _expect(plain_r2.priority == "P2", f"plain dormant should be P2, got {plain_r2.priority}")
    _expect(
        special_r2.priority == "P1",
        f"special personal information should escalate to P1, got {special_r2.priority}",
    )


@scenario
def scenario_unapproved_subprocessor_inherits_special() -> None:
    inventory = _inventory(
        _vendor(
            "front-co",
            subprocessors=["back-co"],
            contract={"subprocessors_approved": False},
        ),
        _vendor("back-co", data={"categories": ["health"], "record_estimate": 2000}),
    )
    result = _score(inventory, "front-co")
    factor_ids = {factor["id"] for factor in result.factors}
    _expect(
        "inherited_special" in factor_ids,
        f"front-co should inherit special data, factors: {sorted(factor_ids)}",
    )
    _expect(
        "unapproved_subprocessors" in factor_ids,
        "the unapproved subprocessor should score",
    )
    _expect(
        "R8" in _rules(inventory),
        "the unapproved subprocessor should also be a finding",
    )
    _expect(
        graph.subprocessor_closure(inventory, "front-co") == ("back-co",),
        "closure should reach the fourth party",
    )


@scenario
def scenario_missing_operator_agreement() -> None:
    inventory = _inventory(
        _vendor(
            "nodpa-co",
            contract={"dpa_signed": False},
            data={"categories": ["identity"], "record_estimate": 3000},
        )
    )
    findings = _findings(inventory)
    r5 = [finding for finding in findings if finding.rule == "R5"]
    _expect(len(r5) == 1 and r5[0].priority == "P1", "a missing DPA should be a P1")
    factor_ids = {factor["id"] for factor in _score(inventory, "nodpa-co").factors}
    _expect("no_dpa" in factor_ids, "the score should carry the no_dpa factor")


@scenario
def scenario_breach_window() -> None:
    slow = _inventory(_vendor("slow-co", contract={"breach_notice_hours": 168}))
    fine = _inventory(_vendor("fine-co", contract={"breach_notice_hours": 24}))
    missing = _inventory(_vendor("quiet-co", contract={"breach_notice_hours": None}))
    _expect("R6" in _rules(slow), "168h against a 72h policy should raise R6")
    _expect("R6" not in _rules(fine), "24h should not raise R6")
    _expect("R6" in _rules(missing), "a missing window should raise R6")


# --------------------------------------------------------------------------
# breach drill
# --------------------------------------------------------------------------


@scenario
def scenario_blast_special_personal() -> None:
    inventory = _inventory(
        _vendor(
            "shared-co",
            data={"categories": ["identity", "health"], "record_estimate": 100000},
            downstream=[
                {
                    "name": "Downstream A",
                    "relationship": "scheme",
                    "data_categories": ["identity", "health"],
                    "record_estimate": 40000,
                },
                {
                    "name": "Downstream B",
                    "relationship": "scheme",
                    "data_categories": ["identity"],
                    "record_estimate": 10000,
                },
            ],
        )
    )
    result = obligations.blast_radius(
        inventory, "shared-co", "2026-12-18T09:00+02:00", POLICY
    )
    _expect(result.special_personal, "health data makes the drill special")
    _expect(
        result.total_records == 150000,
        f"expected 150000 records in total, got {result.total_records}",
    )
    ids = [obligation["id"] for obligation in result.obligations]
    _expect(ids[:3] == ["OB-1", "OB-2", "OB-3"], f"expected OB-1 to OB-3 first, got {ids}")
    _expect(len(result.checklist) == 10, "the s22 checklist should hold 10 items")
    _expect(
        any("downstream" in note for note in result.notes),
        "a shared platform should say so in the notes",
    )


@scenario
def scenario_blast_cross_border_and_gdpr() -> None:
    inventory = _inventory(
        _vendor("eu-co", data={"cross_border": ["IE"]}), gdpr_applies=True
    )
    result = obligations.blast_radius(
        inventory, "eu-co", "2026-12-18T09:00+02:00", POLICY
    )
    ids = [obligation["id"] for obligation in result.obligations]
    _expect("OB-4" in ids, "a transborder vendor should raise the s72 duty")
    _expect("OB-5" in ids, "a GDPR organisation should raise the Article 33 duty")
    gdpr = [obligation for obligation in result.obligations if obligation["id"] == "OB-5"][0]
    _expect(
        gdpr["due"] == "2026-12-21T09:00+02:00",
        f"GDPR is exactly 72 hours, got {gdpr['due']}",
    )
    _expect(gdpr["window"] == "72h statutory", "GDPR should be labelled statutory")


@scenario
def scenario_blast_deadline_math() -> None:
    policy = policy_from_dict({"breach": {"internal_sla_hours": 24}})
    inventory = _inventory(_vendor("any-co"))
    result = obligations.blast_radius(
        inventory, "any-co", "2026-12-18T09:00+02:00", policy
    )
    regulator = [
        obligation for obligation in result.obligations if obligation["id"] == "OB-1"
    ][0]
    _expect(
        regulator["due"] == "2026-12-19T09:00+02:00",
        f"24h SLA should land on the 19th, got {regulator['due']}",
    )
    _expect(
        "no fixed hour count" in str(regulator["notes"]),
        "the note should say POPIA sets no fixed hour count",
    )
    naive = obligations.blast_radius(inventory, "any-co", "2026-12-18T09:00", policy)
    _expect(
        naive.discovered.endswith("+02:00"),
        f"a naive time should take the register offset, got {naive.discovered}",
    )


# --------------------------------------------------------------------------
# revocation
# --------------------------------------------------------------------------


@scenario
def scenario_revoke_apply_idempotent() -> None:
    inventory = _inventory(
        _vendor(
            "gone-co",
            status="terminated",
            access={"account_count": 2, "dormant_accounts": 2, "individual_accounts": False},
        )
    )
    plan = revoke.build_plan(inventory, POLICY)
    _expect(len(plan) >= 2, "this register should need several revocations")
    with tempfile.TemporaryDirectory() as folder:
        state = os.path.join(folder, "state.json")
        first = revoke.apply_plan(plan, state)
        second = revoke.apply_plan(plan, state)
        _expect(first["added"] == len(plan), "the first apply should record every item")
        _expect(second["added"] == 0, f"the second apply added {second['added']} items")
        _expect(
            second["total_applied"] == first["total_applied"],
            "the state should not grow on a second apply",
        )


@scenario
def scenario_revoke_verify_clean() -> None:
    inventory = _inventory(
        _vendor(
            "gone-co",
            status="terminated",
            access={"account_count": 1, "dormant_accounts": 1, "individual_accounts": False},
        )
    )
    plan = revoke.build_plan(inventory, POLICY)
    _expect(bool(plan), "this register should need revocations")
    with tempfile.TemporaryDirectory() as folder:
        state = os.path.join(folder, "state.json")
        revoke.apply_plan(plan, state)
        loaded = revoke.load_state(state)
        # The register has now caught up with the revocations.
        fixed = _inventory(
            _vendor("gone-co", status="terminated", access={"account_count": 0})
        )
        problems = revoke.verify_state(plan, loaded, fixed)
    _expect(not problems, f"a recorded and applied revocation should verify, got {problems}")


@scenario
def scenario_revoke_verify_detects_regression() -> None:
    inventory = _inventory(
        _vendor("gone-co", status="terminated", access={"account_count": 1})
    )
    plan = revoke.build_plan(inventory, POLICY)
    with tempfile.TemporaryDirectory() as folder:
        state = os.path.join(folder, "state.json")
        revoke.apply_plan(plan, state)
        loaded = revoke.load_state(state)
        # Nothing changed in the register: the record says revoked, the register
        # still shows the account, so verify must say so.
        problems = revoke.verify_state(plan, loaded, inventory)
        # And a vendor that came back as active is caught the same way.
        regressed = _inventory(
            _vendor("gone-co", status="active", access={"account_count": 1})
        )
        again = revoke.verify_state(plan, loaded, regressed)
    _expect(
        any("unconfirmed" in problem for problem in problems),
        f"verify should flag an unchanged register, got {problems}",
    )
    _expect(
        any("still lists it as active" in problem for problem in again),
        f"verify should flag a vendor back to active, got {again}",
    )


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------


@scenario
def scenario_report_contains_findings() -> None:
    inventory = _inventory(
        _vendor(
            "bad-co",
            status="terminated",
            access={"account_count": 2, "mfa": False, "individual_accounts": False},
        )
    )
    results = scoring.score_inventory(inventory, POLICY)
    findings = _findings(inventory)
    payload = report.audit_payload(inventory, POLICY, results, findings)
    page = report.to_html(payload, plan=revoke.build_plan(inventory, POLICY))
    for finding in findings:
        _expect(finding.id in page, f"{finding.id} is missing from the HTML report")
        _expect(finding.vendor_name in page, "the vendor name is missing from the report")
    _expect("Revocation plan" in page, "the plan section should be rendered")
    _expect(payload["summary"]["vendors"] == 1, "the payload should count one vendor")


@scenario
def scenario_sarif_shape() -> None:
    inventory = _inventory(
        _vendor(
            "bad-co",
            status="terminated",
            access={"account_count": 2, "mfa": False, "individual_accounts": False},
            data={"categories": ["health"], "record_estimate": 2000},
        )
    )
    findings = _findings(inventory)
    sarif = report.to_sarif(inventory, findings)
    run = sarif["runs"][0]
    _expect(sarif["version"] == "2.1.0", "SARIF version should be 2.1.0")
    _expect(
        len(run["results"]) == len(findings),
        f"expected {len(findings)} results, got {len(run['results'])}",
    )
    _expect(
        len({result["ruleId"] for result in run["results"]})
        == len(run["tool"]["driver"]["rules"]),
        "every rule used should appear once in the driver rules",
    )
    levels = {result["level"] for result in run["results"]}
    _expect(levels <= {"error", "warning", "note"}, f"unexpected levels {levels}")
    _expect("error" in levels, "a P1 should be an error")


@scenario
def scenario_cycle_safe() -> None:
    inventory = _inventory(
        _vendor("a-co", subprocessors=["b-co"]),
        _vendor("b-co", subprocessors=["a-co"]),
    )
    closure = graph.subprocessor_closure(inventory, "a-co")
    _expect(closure == ("b-co",), f"a cycle should terminate, got {closure}")
    _expect(
        graph.find_cycles(inventory) == [("a-co", "b-co")],
        f"the cycle should be reported once, got {graph.find_cycles(inventory)}",
    )


def run(verbose: bool = True) -> int:
    passed = 0
    failures: List[Tuple[str, str]] = []
    for index, (name, func) in enumerate(SCENARIOS, start=1):
        try:
            func()
            passed += 1
            if verbose:
                print(f"  {index:>2}. {name:<44} PASS")
        except AssertionError as exc:
            failures.append((name, str(exc)))
            print(f"  {index:>2}. {name:<44} FAIL  {exc}")
        except Exception as exc:  # noqa: BLE001 - the harness reports, it does not crash
            failures.append((name, f"{type(exc).__name__}: {exc}"))
            print(f"  {index:>2}. {name:<44} ERROR {type(exc).__name__}: {exc}")
    print(f"\n{passed}/{len(SCENARIOS)} scenarios passed")
    if failures:
        print("failed:")
        for name, reason in failures:
            print(f"  - {name}: {reason}")
    return 0 if not failures else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(run())
