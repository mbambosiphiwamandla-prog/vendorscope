"""Schema and policy loading."""

from __future__ import annotations

import unittest
from datetime import date

from vendorscope.model import (
    InventoryError,
    ValidationError,
    inventory_from_dict,
    policy_from_dict,
)

from .helpers import raw_inventory, raw_vendor


class InventoryValidationTests(unittest.TestCase):
    def test_minimal_register_loads(self) -> None:
        inventory = inventory_from_dict(raw_inventory(raw_vendor()))
        self.assertEqual(len(inventory), 1)
        self.assertEqual(inventory.organisation, "Test Organisation (Pty) Ltd")
        self.assertEqual(inventory.timezone_offset, "+02:00")
        self.assertTrue(inventory.popia_applies)
        self.assertFalse(inventory.gdpr_applies)

    def test_organisation_may_be_a_plain_string(self) -> None:
        inventory = inventory_from_dict(
            {"organisation": "Solo Org", "vendors": [raw_vendor()]}
        )
        self.assertEqual(inventory.organisation, "Solo Org")

    def test_missing_organisation_name_is_reported(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict({"organisation": {}, "vendors": [raw_vendor()]})
        self.assertIn("organisation.name: required", caught.exception.problems)

    def test_duplicate_vendor_id_is_reported(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(raw_vendor("dup"), raw_vendor("dup")))
        self.assertTrue(
            any("duplicate id" in problem for problem in caught.exception.problems)
        )

    def test_unknown_subprocessor_is_reported(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(
                raw_inventory(raw_vendor("front", subprocessors=["ghost"]))
            )
        self.assertTrue(
            any("unknown id 'ghost'" in problem for problem in caught.exception.problems)
        )

    def test_vendor_cannot_be_its_own_subprocessor(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(raw_vendor("loop", subprocessors=["loop"])))
        self.assertTrue(
            any("its own subprocessor" in problem for problem in caught.exception.problems)
        )

    def test_unknown_status_is_reported(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(raw_vendor(status="paused")))
        self.assertTrue(
            any("status" in problem for problem in caught.exception.problems)
        )

    def test_unknown_access_method_is_reported(self) -> None:
        entry = raw_vendor()
        entry["access"]["method"] = "telepathy"
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(entry))
        self.assertTrue(
            any("method" in problem for problem in caught.exception.problems)
        )

    def test_unknown_data_category_is_reported(self) -> None:
        entry = raw_vendor()
        entry["data"]["categories"] = ["identity", "dna"]
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(entry))
        self.assertTrue(
            any("dna" in problem for problem in caught.exception.problems)
        )

    def test_dormant_accounts_cannot_exceed_accounts(self) -> None:
        entry = raw_vendor()
        entry["access"]["account_count"] = 1
        entry["access"]["dormant_accounts"] = 4
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(entry))
        self.assertTrue(
            any("dormant" in problem for problem in caught.exception.problems)
        )

    def test_negative_numbers_are_reported(self) -> None:
        entry = raw_vendor()
        entry["data"]["record_estimate"] = -5
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(entry))
        self.assertTrue(
            any("record_estimate" in problem for problem in caught.exception.problems)
        )

    def test_bad_date_is_reported(self) -> None:
        entry = raw_vendor()
        entry["contract"]["dpa_date"] = "01/01/2025"
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(entry))
        self.assertTrue(
            any("dpa_date" in problem for problem in caught.exception.problems)
        )

    def test_bad_timezone_offset_is_reported(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(
                raw_inventory(raw_vendor(), timezone_offset="SAST")
            )
        self.assertTrue(
            any("timezone_offset" in problem for problem in caught.exception.problems)
        )

    def test_empty_vendor_list_is_reported(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict({"organisation": {"name": "Org"}, "vendors": []})
        self.assertIn("vendors: expected a non-empty list", caught.exception.problems)

    def test_every_problem_is_reported_at_once(self) -> None:
        entry = raw_vendor(status="paused")
        entry["access"]["method"] = "telepathy"
        entry["data"]["categories"] = ["dna"]
        with self.assertRaises(ValidationError) as caught:
            inventory_from_dict(raw_inventory(entry))
        self.assertGreaterEqual(len(caught.exception.problems), 3)

    def test_by_id_raises_for_unknown_vendor(self) -> None:
        inventory = inventory_from_dict(raw_inventory(raw_vendor("known")))
        with self.assertRaises(InventoryError) as caught:
            inventory.by_id("missing")
        self.assertIn("known", str(caught.exception))

    def test_defaults_are_applied(self) -> None:
        entry = {
            "id": "bare-co",
            "name": "Bare Co",
            "service": "nothing declared",
        }
        inventory = inventory_from_dict(raw_inventory(entry))
        vendor = inventory.by_id("bare-co")
        self.assertEqual(vendor.status, "active")
        self.assertEqual(vendor.access.method, "sso_oauth")
        self.assertFalse(vendor.contract.dpa_signed)
        self.assertIsNone(vendor.contract.breach_notice_hours)
        self.assertEqual(vendor.data.categories, ())

    def test_dpa_date_is_parsed(self) -> None:
        inventory = inventory_from_dict(raw_inventory(raw_vendor()))
        self.assertEqual(inventory.by_id("raw-co").contract.dpa_date, date(2025, 1, 1))

    def test_cross_border_codes_are_upper_cased(self) -> None:
        entry = raw_vendor()
        entry["data"]["cross_border"] = ["ie", "de"]
        inventory = inventory_from_dict(raw_inventory(entry))
        self.assertEqual(inventory.by_id("raw-co").data.cross_border, ("IE", "DE"))

    def test_duplicate_categories_are_collapsed(self) -> None:
        entry = raw_vendor()
        entry["data"]["categories"] = ["identity", "identity", "contact"]
        inventory = inventory_from_dict(raw_inventory(entry))
        self.assertEqual(inventory.by_id("raw-co").data.categories, ("identity", "contact"))


class PolicyValidationTests(unittest.TestCase):
    def test_defaults(self) -> None:
        policy = policy_from_dict({})
        self.assertEqual(policy.review_days_max, 180)
        self.assertEqual(policy.dormant_days_max, 90)
        self.assertEqual(policy.breach_notice_hours_max, 72)
        self.assertEqual(policy.internal_breach_sla_hours, 72)
        self.assertTrue(policy.require_dpa)

    def test_thresholds_are_read(self) -> None:
        policy = policy_from_dict(
            {"thresholds": {"review_days_max": 90}, "breach": {"internal_sla_hours": 24}}
        )
        self.assertEqual(policy.review_days_max, 90)
        self.assertEqual(policy.internal_breach_sla_hours, 24)
        self.assertEqual(policy.dormant_days_max, 90)

    def test_weight_override(self) -> None:
        policy = policy_from_dict({"weights": {"no_dpa": 30}})
        self.assertEqual(policy.weight("no_dpa", 15), 30)
        self.assertEqual(policy.weight("volume", 10), 10)

    def test_band_boundaries(self) -> None:
        policy = policy_from_dict({})
        self.assertEqual(policy.band(0), "low")
        self.assertEqual(policy.band(24), "low")
        self.assertEqual(policy.band(25), "medium")
        self.assertEqual(policy.band(49), "medium")
        self.assertEqual(policy.band(50), "high")
        self.assertEqual(policy.band(74), "high")
        self.assertEqual(policy.band(75), "critical")
        self.assertEqual(policy.band(100), "critical")

    def test_custom_bands(self) -> None:
        policy = policy_from_dict(
            {
                "bands": [
                    {"min": 90, "band": "severe"},
                    {"min": 40, "band": "watch"},
                    {"min": 0, "band": "fine"},
                ]
            }
        )
        self.assertEqual(policy.band(95), "severe")
        self.assertEqual(policy.band(50), "watch")
        self.assertEqual(policy.band(10), "fine")

    def test_bands_must_start_at_zero(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            policy_from_dict({"bands": [{"min": 50, "band": "high"}]})
        self.assertTrue(
            any("start at 0" in problem for problem in caught.exception.problems)
        )

    def test_invalid_threshold_is_reported(self) -> None:
        with self.assertRaises(ValidationError) as caught:
            policy_from_dict({"thresholds": {"review_days_max": 0}})
        self.assertTrue(
            any("review_days_max" in problem for problem in caught.exception.problems)
        )

    def test_unknown_keys_are_ignored(self) -> None:
        policy = policy_from_dict({"thresholds": {"something_else": 5}})
        self.assertEqual(policy.review_days_max, 180)


if __name__ == "__main__":
    unittest.main()
