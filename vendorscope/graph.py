"""The subprocessor graph.

A vendor that cannot reach special personal information itself can still hand
it to a fourth party that does. These helpers answer "what does this vendor's
data really reach", and they refuse to hang on a circular register.
"""

from __future__ import annotations

from typing import Dict, List, Set, Tuple

from .model import SPECIAL_CATEGORIES, Inventory


def subprocessor_closure(inventory: Inventory, vendor_id: str) -> Tuple[str, ...]:
    """Every vendor reachable through subprocessor links, excluding the root."""
    root = inventory.by_id(vendor_id)
    seen: Set[str] = set()
    stack: List[str] = list(root.subprocessors)
    while stack:
        current = stack.pop()
        if current in seen or current == vendor_id:
            continue
        seen.add(current)
        stack.extend(inventory.by_id(current).subprocessors)
    return tuple(sorted(seen))


def inherited_categories(inventory: Inventory, vendor_id: str) -> Tuple[str, ...]:
    categories: Set[str] = set()
    for reached in subprocessor_closure(inventory, vendor_id):
        categories.update(inventory.by_id(reached).data.categories)
    return tuple(sorted(categories))


def inherited_special(inventory: Inventory, vendor_id: str) -> bool:
    for reached in subprocessor_closure(inventory, vendor_id):
        vendor = inventory.by_id(reached)
        if vendor.data.has_special or any(
            category in SPECIAL_CATEGORIES for category in vendor.data.categories
        ):
            return True
    return False


def find_cycles(inventory: Inventory) -> List[Tuple[str, ...]]:
    """Circular subprocessor links, each reported once in sorted order."""
    cycles: Set[Tuple[str, ...]] = set()
    colour: Dict[str, int] = {}

    def visit(node: str, path: List[str]) -> None:
        colour[node] = 1
        for nxt in inventory.by_id(node).subprocessors:
            state = colour.get(nxt)
            if state == 1:
                if nxt in path:
                    cycles.add(tuple(sorted(path[path.index(nxt):])))
            elif state is None:
                visit(nxt, path + [nxt])
        colour[node] = 2

    for vendor in inventory.vendors:
        if colour.get(vendor.id) is None:
            visit(vendor.id, [vendor.id])
    return sorted(cycles)


def fanout(inventory: Inventory) -> Dict[str, int]:
    """How many register entries name each vendor as a subprocessor."""
    counts: Dict[str, int] = {}
    for vendor in inventory.vendors:
        for sub in vendor.subprocessors:
            counts[sub] = counts.get(sub, 0) + 1
    return counts
