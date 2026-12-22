"""Rendering: payload, HTML, SARIF and the console text."""

from __future__ import annotations

import json
import unittest

from vendorscope import obligations, report, revoke, scoring
from vendorscope.model import Access, Contract, DataProfile, DownstreamController
from vendorscope.policy import evaluate

from .helpers import policy, register, vendor

DISCOVERED = "2026-12-18T09:00+02:00"


def build(*vendors, **org):
    inventory = register(*vendors, **org)
    rule_set = policy()
    results = scoring.score_inventory(inventory, rule_set)
    findings = evaluate(inventory, rule_set)
    payload = report.audit_payload(inventory, rule_set, results, findings)
    return inventory, rule_set, results, findings, payload


class PayloadTests(unittest.TestCase):
    def test_summary_counts(self) -> None:
        _, _, _, findings, payload = build(
            vendor("bad-co", status="terminated", access=Access(account_count=2)),
            vendor("clean-co"),
        )
        summary = payload["summary"]
        self.assertEqual(summary["vendors"], 2)
        self.assertEqual(summary["findings_total"], len(findings))
        self.assertEqual(summary["vendors_with_personal_data"], 2)
        self.assertIn("by_band", summary)
        self.assertEqual(summary["records_in_reach"], 2000)

    def test_vendor_entries_carry_context(self) -> None:
        _, _, _, _, payload = build(vendor("a-co", data=DataProfile(categories=("health",), record_estimate=5000)))
        entry = payload["vendors"][0]
        self.assertEqual(entry["data"]["categories"], ["health"])
        self.assertTrue(entry["data"]["special_personal"])
        self.assertEqual(entry["access"]["label"], "single sign-on / OAuth app")
        self.assertIn("contract", entry)

    def test_json_round_trips(self) -> None:
        _, _, _, _, payload = build(vendor("a-co"))
        parsed = json.loads(report.to_json(payload))
        self.assertEqual(parsed["tool"], "vendorscope")

    def test_sarif_shape(self) -> None:
        inventory, _, _, findings, _ = build(
            vendor(
                "bad-co",
                status="terminated",
                access=Access(account_count=2, mfa=False, individual_accounts=False),
                data=DataProfile(categories=("health",), record_estimate=5000),
            )
        )
        sarif = report.to_sarif(inventory, findings)
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(run["results"]), len(findings))
        self.assertEqual(
            len(run["tool"]["driver"]["rules"]),
            len({finding.rule for finding in findings}),
        )
        self.assertIn("error", {result["level"] for result in run["results"]})

    def test_sarif_levels_follow_priority(self) -> None:
        inventory, _, _, findings, _ = build(
            vendor("bad-co", status="terminated", access=Access(account_count=2)),
            vendor("late-co", access=Access(last_review_days=400)),
        )
        sarif = report.to_sarif(inventory, findings)
        by_priority = {
            finding.priority: None for finding in findings
        }
        for result in sarif["runs"][0]["results"]:
            by_priority[result["properties"]["priority"]] = result["level"]
        self.assertEqual(by_priority["P1"], "error")
        self.assertEqual(by_priority["P2"], "warning")


class HtmlTests(unittest.TestCase):
    def test_escapes_vendor_names(self) -> None:
        _, _, _, _, payload = build(vendor("x-co", name="<script>alert(1)</script>"))
        page = report.to_html(payload)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_contains_every_finding(self) -> None:
        _, _, _, findings, payload = build(
            vendor("bad-co", status="terminated", access=Access(account_count=2))
        )
        page = report.to_html(payload)
        for finding in findings:
            self.assertIn(finding.id, page)

    def test_blast_section(self) -> None:
        inventory, rule_set, results, findings, payload = build(
            vendor(
                "platform-co",
                data=DataProfile(categories=("health",), record_estimate=1000),
                downstream_controllers=(
                    DownstreamController(
                        name="Scheme A",
                        relationship="administrator",
                        data_categories=("health",),
                        record_estimate=2000,
                    ),
                ),
            )
        )
        blast = obligations.blast_radius(inventory, "platform-co", DISCOVERED, rule_set)
        page = report.to_html(payload, blast=blast)
        self.assertIn("Breach drill", page)
        self.assertIn("Scheme A", page)
        self.assertIn("OB-1", page)
        self.assertIn("C10", page)

    def test_plan_section(self) -> None:
        inventory, rule_set, results, findings, payload = build(
            vendor("gone-co", status="terminated", access=Access(account_count=2))
        )
        plan = revoke.build_plan(inventory, rule_set)
        page = report.to_html(payload, plan=plan)
        self.assertIn("Revocation plan", page)
        self.assertIn("Terminate all vendor access", page)

    def test_notice_is_rendered(self) -> None:
        _, _, _, _, payload = build(vendor("a-co"))
        page = report.to_html(payload, notice="Synthetic demo data")
        self.assertIn("Synthetic demo data", page)

    def test_no_findings_message(self) -> None:
        _, _, _, findings, payload = build(vendor("clean-co"))
        self.assertEqual(findings, [])
        page = report.to_html(payload)
        self.assertIn("No findings", page)


class TextTests(unittest.TestCase):
    def test_audit_text_lists_vendors_and_findings(self) -> None:
        _, _, _, findings, payload = build(
            vendor("bad-co", name="Bad Co", status="terminated", access=Access(account_count=2))
        )
        text = report.audit_text(payload)
        self.assertIn("Bad Co", text)
        self.assertIn("FINDINGS", text)
        for finding in findings:
            self.assertIn(finding.id, text)

    def test_blast_text_lists_obligations(self) -> None:
        inventory = register(vendor("v-co"))
        rule_set = policy()
        result = obligations.blast_radius(inventory, "v-co", DISCOVERED, rule_set)
        text = report.blast_text(result)
        self.assertIn("BREACH DRILL", text)
        self.assertIn("OB-1", text)
        self.assertIn("NOTIFICATION CHECKLIST", text)

    def test_plan_text_empty(self) -> None:
        self.assertIn("nothing to revoke", report.plan_text([]))

    def test_plan_text_rows(self) -> None:
        inventory = register(vendor("gone-co", status="terminated", access=Access(account_count=2)))
        rule_set = policy()
        text = report.plan_text(revoke.build_plan(inventory, rule_set), "state.json")
        self.assertIn("Terminate all vendor access", text)
        self.assertIn("state.json", text)


if __name__ == "__main__":
    unittest.main()
