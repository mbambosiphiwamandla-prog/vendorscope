"""Revocation: the plan, the state file, and the check against the register."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from vendorscope import revoke
from vendorscope.model import Access, Contract, DataProfile

from .helpers import policy, register, vendor


class PlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy()

    def plan(self, *vendors):
        return revoke.build_plan(register(*vendors), self.policy)

    def keys(self, items) -> set:
        return {item.key for item in items}

    def test_clean_vendor_needs_nothing(self) -> None:
        self.assertEqual(self.plan(vendor()), [])

    def test_terminated_vendor_is_revoked(self) -> None:
        items = self.plan(vendor("gone-co", status="terminated", access=Access(account_count=2)))
        self.assertIn("gone-co:revoke_access", self.keys(items))
        self.assertEqual(items[0].priority, "P1")

    def test_offboarding_past_the_limit(self) -> None:
        items = self.plan(vendor("off-co", status="offboarding", access=Access(last_review_days=45)))
        self.assertIn("off-co:complete_offboarding", self.keys(items))

    def test_offboarding_within_the_limit(self) -> None:
        self.assertEqual(self.plan(vendor("off-co", status="offboarding", access=Access(last_review_days=10))), [])

    def test_shared_accounts(self) -> None:
        items = self.plan(vendor("shared-co", access=Access(account_count=3, individual_accounts=False)))
        self.assertIn("shared-co:disable_shared_accounts", self.keys(items))

    def test_dormant_accounts(self) -> None:
        items = self.plan(vendor("sleepy-co", access=Access(account_count=3, dormant_accounts=2)))
        entry = [item for item in items if item.action == "disable_dormant_accounts"][0]
        self.assertEqual(entry.accounts, 2)

    def test_shared_api_key_without_an_agreement(self) -> None:
        items = self.plan(
            vendor(
                "key-co",
                access=Access(method="api_key_shared", account_count=1),
                contract=Contract(dpa_signed=False, breach_notice_hours=None),
            )
        )
        self.assertIn("key-co:rotate_api_key", self.keys(items))

    def test_bulk_export_without_an_agreement(self) -> None:
        items = self.plan(
            vendor(
                "export-co",
                access=Access(method="bulk_export", account_count=1),
                contract=Contract(dpa_signed=False, breach_notice_hours=None),
                data=DataProfile(categories=("identity",)),
            )
        )
        self.assertIn("export-co:close_bulk_export", self.keys(items))

    def test_bulk_export_with_an_agreement_needs_nothing(self) -> None:
        items = self.plan(
            vendor(
                "export-co",
                access=Access(method="bulk_export", account_count=1),
                data=DataProfile(categories=("identity",)),
            )
        )
        self.assertEqual(items, [])

    def test_priority_escalates_for_special_data(self) -> None:
        items = self.plan(
            vendor(
                "special-co",
                access=Access(account_count=3, individual_accounts=False),
                data=DataProfile(categories=("health",)),
            )
        )
        entry = [item for item in items if item.action == "disable_shared_accounts"][0]
        self.assertEqual(entry.priority, "P1")

    def test_ordering_closes_the_door_first(self) -> None:
        items = self.plan(
            vendor(
                "bad-co",
                status="terminated",
                access=Access(
                    method="api_key_shared",
                    account_count=3,
                    dormant_accounts=2,
                    individual_accounts=False,
                ),
                contract=Contract(dpa_signed=False, breach_notice_hours=None),
                data=DataProfile(categories=("health",)),
            )
        )
        actions = [item.action for item in items]
        self.assertEqual(actions[0], "revoke_access")
        self.assertLess(actions.index("disable_shared_accounts"), actions.index("disable_dormant_accounts"))
        self.assertLess(actions.index("disable_dormant_accounts"), actions.index("rotate_api_key"))

    def test_keys_are_unique(self) -> None:
        items = self.plan(
            vendor(
                "bad-co",
                access=Access(method="api_key_shared", account_count=3, dormant_accounts=2, individual_accounts=False),
                contract=Contract(dpa_signed=False, breach_notice_hours=None),
            )
        )
        keys = [item.key for item in items]
        self.assertEqual(len(keys), len(set(keys)))

    def test_as_dict(self) -> None:
        items = self.plan(vendor("gone-co", status="terminated", access=Access(account_count=2)))
        payload = items[0].as_dict()
        self.assertEqual(payload["vendor_id"], "gone-co")
        self.assertIn("action_label", payload)


class StateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy()
        self.folder = tempfile.TemporaryDirectory()
        self.state_path = os.path.join(self.folder.name, "state.json")
        self.inventory = register(
            vendor(
                "gone-co",
                status="terminated",
                access=Access(account_count=2, dormant_accounts=2, individual_accounts=False),
            )
        )
        self.plan = revoke.build_plan(self.inventory, self.policy)

    def tearDown(self) -> None:
        self.folder.cleanup()

    def test_apply_records_every_item(self) -> None:
        summary = revoke.apply_plan(self.plan, self.state_path)
        self.assertEqual(summary["added"], len(self.plan))
        self.assertTrue(os.path.exists(self.state_path))

    def test_apply_is_idempotent(self) -> None:
        first = revoke.apply_plan(self.plan, self.state_path)
        second = revoke.apply_plan(self.plan, self.state_path)
        self.assertEqual(second["added"], 0)
        self.assertEqual(second["total_applied"], first["total_applied"])

    def test_state_file_shape(self) -> None:
        revoke.apply_plan(self.plan, self.state_path)
        with open(self.state_path, encoding="utf-8") as handle:
            state = json.load(handle)
        self.assertEqual(state["tool"], "vendorscope")
        self.assertEqual(state["version"], 1)
        self.assertTrue(state["updated"])
        self.assertEqual(len(state["applied"]), len(self.plan))
        for entry in state["applied"]:
            self.assertIn("key", entry)
            self.assertIn("applied_at", entry)

    def test_missing_state_file_is_empty(self) -> None:
        state = revoke.load_state(os.path.join(self.folder.name, "nothing.json"))
        self.assertEqual(state["applied"], [])

    def test_bad_version_is_rejected(self) -> None:
        with open(self.state_path, "w", encoding="utf-8") as handle:
            json.dump({"version": 99, "applied": []}, handle)
        with self.assertRaises(ValueError):
            revoke.load_state(self.state_path)

    def test_bad_shape_is_rejected(self) -> None:
        with open(self.state_path, "w", encoding="utf-8") as handle:
            json.dump({"version": 1, "applied": "everything"}, handle)
        with self.assertRaises(ValueError):
            revoke.load_state(self.state_path)

    def test_verify_reports_outstanding(self) -> None:
        state = revoke.load_state(self.state_path)
        problems = revoke.verify_state(self.plan, state, self.inventory)
        self.assertEqual(len(problems), len(self.plan))
        self.assertTrue(all(problem.startswith("outstanding:") for problem in problems))

    def test_verify_reports_unconfirmed(self) -> None:
        revoke.apply_plan(self.plan, self.state_path)
        state = revoke.load_state(self.state_path)
        problems = revoke.verify_state(self.plan, state, self.inventory)
        self.assertTrue(any("unconfirmed" in problem for problem in problems), problems)

    def test_verify_clean_once_the_register_catches_up(self) -> None:
        revoke.apply_plan(self.plan, self.state_path)
        state = revoke.load_state(self.state_path)
        fixed = register(vendor("gone-co", status="terminated", access=Access(account_count=0)))
        self.assertEqual(revoke.verify_state(self.plan, state, fixed), [])

    def test_verify_reports_a_vendor_that_left_the_register(self) -> None:
        revoke.apply_plan(self.plan, self.state_path)
        state = revoke.load_state(self.state_path)
        problems = revoke.verify_state([], state, register(vendor("other-co")))
        self.assertTrue(any(problem.startswith("stale:") for problem in problems), problems)


if __name__ == "__main__":
    unittest.main()
