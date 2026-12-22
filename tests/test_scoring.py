"""Scoring: each factor, its cap, and the sum."""

from __future__ import annotations

import unittest

from vendorscope.model import Access, Contract, DataProfile
from vendorscope.scoring import (
    ACCESS_POINTS,
    CATEGORY_POINTS,
    band_counts,
    score_inventory,
    score_vendor,
)

from .helpers import policy, register, vendor


def factor_ids(result):
    return {factor["id"] for factor in result.factors}


def points_for(result, factor_id):
    for factor in result.factors:
        if factor["id"] == factor_id:
            return int(factor["points"])
    return 0


class FactorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy()

    def test_data_sensitivity_is_capped(self) -> None:
        result = score_vendor(
            vendor(data=DataProfile(categories=("health", "biometric", "children"))),
            self.policy,
        )
        self.assertEqual(points_for(result, "data_sensitivity"), 25)
        self.assertEqual(CATEGORY_POINTS["health"], 18)

    def test_single_category_points(self) -> None:
        result = score_vendor(
            vendor(data=DataProfile(categories=("contact",))), self.policy
        )
        self.assertEqual(points_for(result, "data_sensitivity"), 4)

    def test_special_personal_factor(self) -> None:
        result = score_vendor(
            vendor(data=DataProfile(categories=("health",), special_personal=True)),
            self.policy,
        )
        self.assertIn("special_personal", factor_ids(result))

    def test_special_personal_flag_without_category(self) -> None:
        result = score_vendor(
            vendor(data=DataProfile(categories=("identity",), special_personal=True)),
            self.policy,
        )
        self.assertIn("special_personal", factor_ids(result))

    def test_access_method_points(self) -> None:
        for method, expected in ACCESS_POINTS.items():
            with self.subTest(method=method):
                result = score_vendor(
                    vendor(access=Access(method=method, mfa=True, individual_accounts=True, account_count=2)),
                    self.policy,
                )
                self.assertEqual(points_for(result, "access_method"), expected)

    def test_shared_accounts_factor(self) -> None:
        result = score_vendor(
            vendor(access=Access(individual_accounts=False, account_count=3)),
            self.policy,
        )
        self.assertEqual(points_for(result, "shared_accounts"), 10)

    def test_no_mfa_needs_standing_access(self) -> None:
        with_access = score_vendor(
            vendor(access=Access(mfa=False, account_count=2)), self.policy
        )
        without_access = score_vendor(
            vendor(access=Access(mfa=False, account_count=0)), self.policy
        )
        self.assertIn("no_mfa", factor_ids(with_access))
        self.assertNotIn("no_mfa", factor_ids(without_access))

    def test_dormant_accounts_are_capped(self) -> None:
        one = score_vendor(
            vendor(access=Access(account_count=5, dormant_accounts=1)), self.policy
        )
        five = score_vendor(
            vendor(access=Access(account_count=5, dormant_accounts=5)), self.policy
        )
        self.assertEqual(points_for(one, "dormant_accounts"), 2)
        self.assertEqual(points_for(five, "dormant_accounts"), 6)

    def test_review_overdue(self) -> None:
        late = score_vendor(
            vendor(access=Access(last_review_days=181)), self.policy
        )
        on_time = score_vendor(
            vendor(access=Access(last_review_days=180)), self.policy
        )
        self.assertIn("review_overdue", factor_ids(late))
        self.assertNotIn("review_overdue", factor_ids(on_time))

    def test_missing_dpa(self) -> None:
        result = score_vendor(
            vendor(contract=Contract(dpa_signed=False, breach_notice_hours=24)),
            self.policy,
        )
        self.assertEqual(points_for(result, "no_dpa"), 15)

    def test_missing_breach_window(self) -> None:
        result = score_vendor(
            vendor(contract=Contract(dpa_signed=True, breach_notice_hours=None)),
            self.policy,
        )
        self.assertIn("slow_breach_notice", factor_ids(result))

    def test_slow_breach_window(self) -> None:
        slow = score_vendor(
            vendor(contract=Contract(dpa_signed=True, breach_notice_hours=96)),
            self.policy,
        )
        fine = score_vendor(
            vendor(contract=Contract(dpa_signed=True, breach_notice_hours=72)),
            self.policy,
        )
        self.assertIn("slow_breach_notice", factor_ids(slow))
        self.assertNotIn("slow_breach_notice", factor_ids(fine))

    def test_missing_audit_rights(self) -> None:
        result = score_vendor(
            vendor(contract=Contract(dpa_signed=True, breach_notice_hours=24, audit_rights=False)),
            self.policy,
        )
        self.assertEqual(points_for(result, "no_audit_rights"), 5)

    def test_unapproved_subprocessors(self) -> None:
        result = score_vendor(
            vendor(
                contract=Contract(
                    dpa_signed=True,
                    breach_notice_hours=24,
                    audit_rights=True,
                    subprocessors_approved=False,
                ),
                subprocessors=("sub-co",),
            ),
            self.policy,
        )
        self.assertEqual(points_for(result, "unapproved_subprocessors"), 8)

    def test_volume_scale(self) -> None:
        cases = [(0, 0), (1000, 6), (10000, 8), (100000, 10), (5000000, 10)]
        for records, expected in cases:
            with self.subTest(records=records):
                result = score_vendor(
                    vendor(data=DataProfile(categories=("contact",), record_estimate=records)),
                    self.policy,
                )
                self.assertEqual(points_for(result, "volume"), expected)

    def test_inherited_special(self) -> None:
        result = score_vendor(
            vendor(), self.policy, inherited_special=True, inherited_categories=("health",)
        )
        self.assertEqual(points_for(result, "inherited_special"), 10)

    def test_inherited_special_skipped_when_already_special(self) -> None:
        result = score_vendor(
            vendor(data=DataProfile(categories=("health",))),
            self.policy,
            inherited_special=True,
            inherited_categories=("health",),
        )
        self.assertNotIn("inherited_special", factor_ids(result))

    def test_cross_border(self) -> None:
        result = score_vendor(
            vendor(data=DataProfile(categories=("contact",), cross_border=("IE",))),
            self.policy,
        )
        self.assertEqual(points_for(result, "cross_border"), 6)

    def test_terminated_with_access(self) -> None:
        result = score_vendor(
            vendor(status="terminated", access=Access(account_count=2)), self.policy
        )
        self.assertEqual(points_for(result, "terminated_with_access"), 25)

    def test_terminated_without_access(self) -> None:
        result = score_vendor(
            vendor(status="terminated", access=Access(account_count=0)), self.policy
        )
        self.assertNotIn("terminated_with_access", factor_ids(result))

    def test_score_is_capped_at_one_hundred(self) -> None:
        result = score_vendor(
            vendor(
                status="terminated",
                contract=Contract(dpa_signed=False, breach_notice_hours=None, audit_rights=False, subprocessors_approved=False),
                access=Access(method="db_read_replica", mfa=False, individual_accounts=False, account_count=9, dormant_accounts=9, last_review_days=900),
                data=DataProfile(categories=("health", "biometric", "children", "financial"), record_estimate=9000000, cross_border=("US",)),
                subprocessors=("sub-co",),
            ),
            self.policy,
        )
        self.assertEqual(result.score, 100)

    def test_factors_carry_evidence(self) -> None:
        result = score_vendor(
            vendor(access=Access(method="bulk_export", account_count=3)), self.policy
        )
        self.assertTrue(result.factors)
        for factor in result.factors:
            self.assertIn("label", factor)
            self.assertIn("evidence", factor)
            self.assertGreater(int(factor["points"]), 0)

    def test_weight_override_changes_the_score(self) -> None:
        target = vendor(
            contract=Contract(dpa_signed=False, breach_notice_hours=24)
        )
        baseline = score_vendor(target, policy())
        stricter = score_vendor(target, policy(weights={"no_dpa": 40}))
        self.assertGreater(stricter.score, baseline.score)

    def test_as_dict(self) -> None:
        result = score_vendor(vendor(), self.policy)
        payload = result.as_dict()
        self.assertEqual(payload["vendor_id"], "test-co")
        self.assertEqual(payload["band"], result.band)
        self.assertIsInstance(payload["factors"], list)


class InventoryScoringTests(unittest.TestCase):
    def test_results_are_sorted_worst_first(self) -> None:
        inventory = register(
            vendor("clean-co"),
            vendor(
                "bad-co",
                access=Access(method="db_read_replica", mfa=False, account_count=4),
                data=DataProfile(categories=("health",), record_estimate=500000),
            ),
        )
        results = score_inventory(inventory, policy())
        self.assertEqual(results[0].vendor_id, "bad-co")
        self.assertGreaterEqual(results[0].score, results[-1].score)

    def test_inherited_categories_flow_from_the_graph(self) -> None:
        inventory = register(
            vendor("front-co", subprocessors=("back-co",)),
            vendor("back-co", data=DataProfile(categories=("health",))),
        )
        results = {result.vendor_id: result for result in score_inventory(inventory, policy())}
        self.assertIn("inherited_special", factor_ids(results["front-co"]))
        self.assertNotIn("inherited_special", factor_ids(results["back-co"]))

    def test_band_counts(self) -> None:
        inventory = register(vendor("a-co"), vendor("b-co"))
        counts = band_counts(score_inventory(inventory, policy()))
        self.assertEqual(sum(counts.values()), 2)


if __name__ == "__main__":
    unittest.main()
