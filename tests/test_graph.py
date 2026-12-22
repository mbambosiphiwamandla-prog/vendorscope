"""The subprocessor graph."""

from __future__ import annotations

import unittest

from vendorscope.graph import (
    fanout,
    find_cycles,
    inherited_categories,
    inherited_special,
    subprocessor_closure,
)
from vendorscope.model import DataProfile, InventoryError

from .helpers import register, vendor


class ClosureTests(unittest.TestCase):
    def test_direct_subprocessor(self) -> None:
        inventory = register(
            vendor("front-co", subprocessors=("back-co",)),
            vendor("back-co"),
        )
        self.assertEqual(subprocessor_closure(inventory, "front-co"), ("back-co",))

    def test_transitive_chain(self) -> None:
        inventory = register(
            vendor("a-co", subprocessors=("b-co",)),
            vendor("b-co", subprocessors=("c-co",)),
            vendor("c-co"),
        )
        self.assertEqual(subprocessor_closure(inventory, "a-co"), ("b-co", "c-co"))
        self.assertEqual(subprocessor_closure(inventory, "b-co"), ("c-co",))
        self.assertEqual(subprocessor_closure(inventory, "c-co"), ())

    def test_diamond_is_reported_once(self) -> None:
        inventory = register(
            vendor("top-co", subprocessors=("left-co", "right-co")),
            vendor("left-co", subprocessors=("shared-co",)),
            vendor("right-co", subprocessors=("shared-co",)),
            vendor("shared-co"),
        )
        self.assertEqual(
            subprocessor_closure(inventory, "top-co"),
            ("left-co", "right-co", "shared-co"),
        )

    def test_cycle_terminates(self) -> None:
        inventory = register(
            vendor("a-co", subprocessors=("b-co",)),
            vendor("b-co", subprocessors=("a-co",)),
        )
        self.assertEqual(subprocessor_closure(inventory, "a-co"), ("b-co",))

    def test_unknown_root_raises(self) -> None:
        inventory = register(vendor("a-co"))
        with self.assertRaises(InventoryError):
            subprocessor_closure(inventory, "ghost-co")

    def test_inherited_categories(self) -> None:
        inventory = register(
            vendor("front-co", subprocessors=("back-co",)),
            vendor("back-co", data=DataProfile(categories=("health", "identity"))),
        )
        self.assertEqual(
            inherited_categories(inventory, "front-co"), ("health", "identity")
        )

    def test_inherited_categories_merge_across_depth(self) -> None:
        inventory = register(
            vendor("a-co", subprocessors=("b-co",)),
            vendor("b-co", subprocessors=("c-co",), data=DataProfile(categories=("contact",))),
            vendor("c-co", data=DataProfile(categories=("health",))),
        )
        self.assertEqual(
            inherited_categories(inventory, "a-co"), ("contact", "health")
        )

    def test_inherited_special_from_flag(self) -> None:
        inventory = register(
            vendor("front-co", subprocessors=("back-co",)),
            vendor("back-co", data=DataProfile(categories=("identity",), special_personal=True)),
        )
        self.assertTrue(inherited_special(inventory, "front-co"))

    def test_inherited_special_false_when_clean(self) -> None:
        inventory = register(
            vendor("front-co", subprocessors=("back-co",)),
            vendor("back-co", data=DataProfile(categories=("contact",))),
        )
        self.assertFalse(inherited_special(inventory, "front-co"))


class CycleTests(unittest.TestCase):
    def test_no_cycles(self) -> None:
        inventory = register(
            vendor("a-co", subprocessors=("b-co",)), vendor("b-co")
        )
        self.assertEqual(find_cycles(inventory), [])

    def test_three_node_cycle(self) -> None:
        inventory = register(
            vendor("a-co", subprocessors=("b-co",)),
            vendor("b-co", subprocessors=("c-co",)),
            vendor("c-co", subprocessors=("a-co",)),
        )
        self.assertEqual(find_cycles(inventory), [("a-co", "b-co", "c-co")])

    def test_two_cycles_reported_separately(self) -> None:
        inventory = register(
            vendor("a-co", subprocessors=("b-co",)),
            vendor("b-co", subprocessors=("a-co",)),
            vendor("c-co", subprocessors=("d-co",)),
            vendor("d-co", subprocessors=("c-co",)),
        )
        self.assertEqual(find_cycles(inventory), [("a-co", "b-co"), ("c-co", "d-co")])


class FanoutTests(unittest.TestCase):
    def test_fanout_counts_customers(self) -> None:
        inventory = register(
            vendor("a-co", subprocessors=("host-co",)),
            vendor("b-co", subprocessors=("host-co",)),
            vendor("host-co"),
        )
        self.assertEqual(fanout(inventory), {"host-co": 2})

    def test_fanout_empty(self) -> None:
        self.assertEqual(fanout(register(vendor("a-co"))), {})


if __name__ == "__main__":
    unittest.main()
