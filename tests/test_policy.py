"""Policy rules: one finding per broken expectation, with a priority."""

from __future__ import annotations

import unittest

from vendorscope.model import Access, Contract, DataProfile, DownstreamController
from vendorscope.policy import PRIORITY_RANK, evaluate, evaluate_vendor, priority_counts

from .helpers import policy, register, vendor


class RuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy()

    def rules(self, vendor_object) -> set:
        return {finding.rule for finding in evaluate_vendor(vendor_object, self.policy)}

    def finding(self, vendor_object, rule: str):
        matches = [
            finding
            for finding in evaluate_vendor(vendor_object, self.policy)
            if finding.rule == rule
        ]
        return matches[0] if matches else None

    def test_clean_vendor_has_no_findings(self) -> None:
        self.assertEqual(self.rules(vendor()), set())

    def test_r1_terminated_with_live_access(self) -> None:
        finding = self.finding(
            vendor(status="terminated", access=Access(account_count=2)), "R1"
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P1")

    def test_r1_not_raised_without_access(self) -> None:
        self.assertNotIn(
            "R1", self.rules(vendor(status="terminated", access=Access(account_count=0)))
        )

    def test_r2_dormant_accounts(self) -> None:
        finding = self.finding(
            vendor(access=Access(account_count=3, dormant_accounts=1)), "R2"
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P2")

    def test_r2_escalates_for_special_personal_information(self) -> None:
        finding = self.finding(
            vendor(
                access=Access(account_count=3, dormant_accounts=1),
                data=DataProfile(categories=("health",)),
            ),
            "R2",
        )
        self.assertEqual(finding.priority, "P1")

    def test_r3_shared_accounts(self) -> None:
        finding = self.finding(
            vendor(access=Access(account_count=2, individual_accounts=False)), "R3"
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P2")

    def test_r3_escalates_for_financial_data(self) -> None:
        finding = self.finding(
            vendor(
                access=Access(account_count=2, individual_accounts=False),
                data=DataProfile(categories=("financial",)),
            ),
            "R3",
        )
        self.assertEqual(finding.priority, "P1")

    def test_r4_missing_mfa(self) -> None:
        finding = self.finding(vendor(access=Access(mfa=False, account_count=2)), "R4")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P2")

    def test_r4_not_raised_without_standing_access(self) -> None:
        self.assertNotIn(
            "R4", self.rules(vendor(access=Access(mfa=False, account_count=0)))
        )

    def test_r5_missing_operator_agreement(self) -> None:
        finding = self.finding(
            vendor(contract=Contract(dpa_signed=False, breach_notice_hours=24)), "R5"
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P1")

    def test_r5_not_raised_without_personal_data(self) -> None:
        self.assertNotIn(
            "R5",
            self.rules(
                vendor(
                    contract=Contract(dpa_signed=False, breach_notice_hours=24),
                    data=DataProfile(categories=()),
                )
            ),
        )

    def test_r6_missing_window(self) -> None:
        finding = self.finding(
            vendor(contract=Contract(dpa_signed=True, breach_notice_hours=None)), "R6"
        )
        self.assertIn("No breach notification window", finding.title)

    def test_r6_slow_window(self) -> None:
        finding = self.finding(
            vendor(contract=Contract(dpa_signed=True, breach_notice_hours=120)), "R6"
        )
        self.assertIn("too slow", finding.title)

    def test_r6_not_raised_at_the_limit(self) -> None:
        self.assertNotIn(
            "R6",
            self.rules(vendor(contract=Contract(dpa_signed=True, breach_notice_hours=72))),
        )

    def test_r7_review_overdue(self) -> None:
        finding = self.finding(vendor(access=Access(last_review_days=181)), "R7")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P2")

    def test_r8_unapproved_subprocessors(self) -> None:
        finding = self.finding(
            vendor(
                subprocessors=("sub-co",),
                contract=Contract(
                    dpa_signed=True,
                    breach_notice_hours=24,
                    audit_rights=True,
                    subprocessors_approved=False,
                ),
            ),
            "R8",
        )
        self.assertIsNotNone(finding)
        self.assertIn("sub-co", finding.detail)

    def test_r9_cross_border(self) -> None:
        finding = self.finding(
            vendor(data=DataProfile(categories=("identity",), cross_border=("IE",))), "R9"
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P2")

    def test_r10_audit_rights_for_special(self) -> None:
        finding = self.finding(
            vendor(
                data=DataProfile(categories=("health",)),
                contract=Contract(
                    dpa_signed=True, breach_notice_hours=24, audit_rights=False
                ),
            ),
            "R10",
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P3")

    def test_r10_not_raised_without_special_data(self) -> None:
        self.assertNotIn(
            "R10",
            self.rules(
                vendor(
                    contract=Contract(
                        dpa_signed=True, breach_notice_hours=24, audit_rights=False
                    )
                )
            ),
        )

    def test_r11_large_bulk_export(self) -> None:
        finding = self.finding(
            vendor(
                access=Access(method="bulk_export", account_count=2),
                data=DataProfile(categories=("identity",), record_estimate=250000),
            ),
            "R11",
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P2")

    def test_r11_escalates_for_special_data(self) -> None:
        finding = self.finding(
            vendor(
                access=Access(method="db_read_replica", account_count=2),
                data=DataProfile(categories=("health",), record_estimate=250000),
            ),
            "R11",
        )
        self.assertEqual(finding.priority, "P1")

    def test_r11_not_raised_below_the_limit(self) -> None:
        self.assertNotIn(
            "R11",
            self.rules(
                vendor(
                    access=Access(method="bulk_export", account_count=2),
                    data=DataProfile(categories=("identity",), record_estimate=99999),
                )
            ),
        )

    def test_r12_stalled_offboarding(self) -> None:
        finding = self.finding(
            vendor(status="offboarding", access=Access(last_review_days=45)), "R12"
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.priority, "P2")

    def test_r12_not_raised_for_a_recent_offboarding(self) -> None:
        self.assertNotIn(
            "R12", self.rules(vendor(status="offboarding", access=Access(last_review_days=10)))
        )


class FindingSetTests(unittest.TestCase):
    def test_ids_are_sequential(self) -> None:
        inventory = register(
            vendor(
                "bad-co",
                status="terminated",
                access=Access(account_count=3, dormant_accounts=3, individual_accounts=False, mfa=False),
                contract=Contract(dpa_signed=False, breach_notice_hours=None, audit_rights=False, subprocessors_approved=False),
                data=DataProfile(categories=("health", "financial"), record_estimate=500000),
                subprocessors=("sub-co",),
            ),
            vendor("sub-co", data=DataProfile(categories=("health",))),
        )
        findings = evaluate(inventory, policy())
        self.assertEqual(
            [finding.id for finding in findings],
            [f"F-{index:03d}" for index in range(1, len(findings) + 1)],
        )

    def test_findings_are_sorted_by_priority(self) -> None:
        inventory = register(
            vendor("a-co", access=Access(last_review_days=200)),
            vendor("b-co", status="terminated", access=Access(account_count=2)),
        )
        findings = evaluate(inventory, policy())
        ranks = [PRIORITY_RANK[finding.priority] for finding in findings]
        self.assertEqual(ranks, sorted(ranks))

    def test_every_finding_names_controls(self) -> None:
        inventory = register(
            vendor(
                "bad-co",
                access=Access(account_count=2, mfa=False, individual_accounts=False),
                data=DataProfile(categories=("identity",), cross_border=("US",)),
            )
        )
        findings = evaluate(inventory, policy())
        self.assertTrue(findings)
        for finding in findings:
            self.assertTrue(finding.controls, f"{finding.rule} has no controls")
            self.assertTrue(
                any("POPIA" in control for control in finding.controls),
                f"{finding.rule} has no POPIA reference",
            )

    def test_priority_counts(self) -> None:
        inventory = register(
            vendor(
                "bad-co",
                status="terminated",
                access=Access(account_count=2, mfa=True),
            ),
            vendor("late-co", access=Access(last_review_days=200)),
        )
        counts = priority_counts(evaluate(inventory, policy()))
        self.assertEqual(counts["P1"], 1)
        self.assertEqual(counts["P2"], 1)
        self.assertEqual(counts["P3"], 0)

    def test_finding_as_dict(self) -> None:
        inventory = register(
            vendor("bad-co", status="terminated", access=Access(account_count=2))
        )
        payload = evaluate(inventory, policy())[0].as_dict()
        for key in ("id", "rule", "priority", "vendor_id", "title", "detail", "controls"):
            self.assertIn(key, payload)


if __name__ == "__main__":
    unittest.main()
