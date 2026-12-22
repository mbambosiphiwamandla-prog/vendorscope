"""Breach drill: deadlines, obligations and the s22 checklist."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from vendorscope.model import Access, Contract, DataProfile, DownstreamController, InventoryError
from vendorscope.obligations import blast_radius, parse_instant

from .helpers import policy, register, vendor

DISCOVERED = "2026-12-18T09:00+02:00"


class ParseInstantTests(unittest.TestCase):
    def test_offset_is_kept(self) -> None:
        moment = parse_instant("2026-12-18T09:00+02:00")
        self.assertEqual(moment.utcoffset(), timedelta(hours=2))

    def test_z_suffix(self) -> None:
        moment = parse_instant("2026-12-18T07:00Z")
        self.assertEqual(moment.utcoffset(), timedelta(0))

    def test_naive_takes_the_register_offset(self) -> None:
        moment = parse_instant("2026-12-18T09:00", "+02:00")
        self.assertEqual(moment.utcoffset(), timedelta(hours=2))

    def test_datetime_passes_through(self) -> None:
        given = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
        self.assertEqual(parse_instant(given), given)

    def test_garbage_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_instant("last Tuesday")

    def test_empty_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_instant("")


class BlastTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy()

    def test_default_deadline_is_the_internal_sla(self) -> None:
        inventory = register(vendor("v-co"))
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        regulator = [item for item in result.obligations if item["id"] == "OB-1"][0]
        self.assertEqual(regulator["due"], "2026-12-21T09:00+02:00")
        self.assertEqual(regulator["window"], "72h internal SLA")

    def test_custom_sla_moves_the_deadline(self) -> None:
        inventory = register(vendor("v-co"))
        result = blast_radius(
            inventory, "v-co", DISCOVERED, policy(breach={"internal_sla_hours": 12})
        )
        regulator = [item for item in result.obligations if item["id"] == "OB-1"][0]
        self.assertEqual(regulator["due"], "2026-12-18T21:00+02:00")

    def test_operator_window_comes_from_the_contract(self) -> None:
        inventory = register(
            vendor(
                "v-co",
                contract=Contract(dpa_signed=True, breach_notice_hours=48),
            )
        )
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        operator = [item for item in result.obligations if item["id"] == "OB-3"][0]
        self.assertEqual(operator["due"], "2026-12-20T09:00+02:00")
        self.assertIn("48h agreed", operator["window"])

    def test_operator_without_a_window_is_immediate(self) -> None:
        inventory = register(
            vendor("v-co", contract=Contract(dpa_signed=True, breach_notice_hours=None))
        )
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        operator = [item for item in result.obligations if item["id"] == "OB-3"][0]
        self.assertEqual(operator["due"], DISCOVERED)
        self.assertIn("immediately", operator["window"])

    def test_base_obligations(self) -> None:
        inventory = register(vendor("v-co"))
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        ids = [item["id"] for item in result.obligations]
        self.assertEqual(ids, ["OB-1", "OB-2", "OB-3", "OB-6"])

    def test_cross_border_adds_the_s72_duty(self) -> None:
        inventory = register(
            vendor("v-co", data=DataProfile(categories=("identity",), cross_border=("US",)))
        )
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        self.assertIn("OB-4", [item["id"] for item in result.obligations])

    def test_gdpr_adds_article_33(self) -> None:
        inventory = register(vendor("v-co"), gdpr_applies=True)
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        gdpr = [item for item in result.obligations if item["id"] == "OB-5"][0]
        self.assertEqual(gdpr["due"], "2026-12-21T09:00+02:00")
        self.assertEqual(gdpr["window"], "72h statutory")
        self.assertIn("Article 33", gdpr["basis"])

    def test_no_gdpr_when_not_applicable(self) -> None:
        inventory = register(vendor("v-co"), gdpr_applies=False)
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        self.assertNotIn("OB-5", [item["id"] for item in result.obligations])

    def test_checklist_holds_ten_items(self) -> None:
        inventory = register(vendor("v-co"))
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        self.assertEqual([item["id"] for item in result.checklist], [f"C{index}" for index in range(1, 11)])
        for item in result.checklist:
            self.assertFalse(item["done"])
            self.assertTrue(item["basis"])

    def test_downstream_records_are_added(self) -> None:
        inventory = register(
            vendor(
                "platform-co",
                data=DataProfile(categories=("identity",), record_estimate=1000),
                downstream_controllers=(
                    DownstreamController(
                        name="Scheme A",
                        relationship="administrator",
                        data_categories=("health",),
                        record_estimate=2000,
                    ),
                    DownstreamController(
                        name="Scheme B",
                        relationship="administrator",
                        data_categories=("identity",),
                        record_estimate=3000,
                    ),
                ),
            )
        )
        result = blast_radius(inventory, "platform-co", DISCOVERED, self.policy)
        self.assertEqual(result.downstream_records, 5000)
        self.assertEqual(result.total_records, 6000)
        self.assertEqual(len(result.downstream), 2)
        self.assertTrue(
            any("shared platform" in note for note in result.notes),
            result.notes,
        )

    def test_special_flag_is_inherited_from_a_subprocessor(self) -> None:
        inventory = register(
            vendor("front-co", subprocessors=("back-co",)),
            vendor("back-co", data=DataProfile(categories=("health",))),
        )
        result = blast_radius(inventory, "front-co", DISCOVERED, self.policy)
        self.assertTrue(result.special_personal)
        self.assertEqual(result.inherited_categories, ("health",))

    def test_operator_note_is_always_present(self) -> None:
        inventory = register(vendor("v-co"), organisation="Acme Health (Pty) Ltd")
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        self.assertTrue(
            any("Acme Health (Pty) Ltd" in note for note in result.notes),
            result.notes,
        )

    def test_no_personal_data_is_flagged_as_a_claim(self) -> None:
        inventory = register(vendor("v-co", data=DataProfile(categories=())))
        result = blast_radius(inventory, "v-co", DISCOVERED, self.policy)
        self.assertTrue(any("verify" in note for note in result.notes), result.notes)

    def test_unknown_vendor_raises(self) -> None:
        with self.assertRaises(InventoryError):
            blast_radius(register(vendor("v-co")), "ghost-co", DISCOVERED, self.policy)

    def test_as_dict_shape(self) -> None:
        inventory = register(vendor("v-co"))
        payload = blast_radius(inventory, "v-co", DISCOVERED, self.policy).as_dict()
        self.assertEqual(payload["vendor_id"], "v-co")
        self.assertEqual(payload["records"]["total"], 1000)
        self.assertEqual(len(payload["notification_checklist"]), 10)
        self.assertIn("obligations", payload)


if __name__ == "__main__":
    unittest.main()
