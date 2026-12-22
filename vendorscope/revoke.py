"""Revocation: what to switch off first, and evidence that it happened.

``build_plan`` is read-only. ``apply_plan`` records each item once in a state
file, so running it twice adds nothing the second time. ``verify_state``
re-reads the register and reports anything still planned but not done, or any
access that came back after it was revoked.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from .model import Inventory, Policy, Vendor

ACTION_LABELS: Dict[str, str] = {
    "revoke_access": "Terminate all vendor access",
    "complete_offboarding": "Finish offboarding and disable access",
    "disable_shared_accounts": "Replace shared accounts with named ones",
    "disable_dormant_accounts": "Disable dormant accounts",
    "rotate_api_key": "Rotate the shared API key",
    "close_bulk_export": "Stop the bulk export until an agreement is signed",
}

PRIORITY_RANK = {"P1": 0, "P2": 1, "P3": 2}

# Within one priority, the action that closes the door comes first.
ACTION_ORDER = {
    "revoke_access": 0,
    "complete_offboarding": 0,
    "close_bulk_export": 1,
    "disable_shared_accounts": 2,
    "disable_dormant_accounts": 3,
    "rotate_api_key": 4,
}

STATE_VERSION = 1


@dataclass
class PlanItem:
    vendor_id: str
    vendor_name: str
    action: str
    priority: str
    accounts: int
    reason: str

    @property
    def key(self) -> str:
        return f"{self.vendor_id}:{self.action}"

    @property
    def label(self) -> str:
        return ACTION_LABELS.get(self.action, self.action)

    def as_dict(self) -> Dict[str, object]:
        return {
            "key": self.key,
            "vendor_id": self.vendor_id,
            "vendor_name": self.vendor_name,
            "action": self.action,
            "action_label": self.label,
            "priority": self.priority,
            "accounts": self.accounts,
            "reason": self.reason,
        }


def _sensitive(vendor: Vendor) -> bool:
    return vendor.data.has_special or "financial" in vendor.data.categories


def build_plan(inventory: Inventory, policy: Policy) -> List[PlanItem]:
    items: List[PlanItem] = []
    for vendor in inventory.vendors:
        sensitive = _sensitive(vendor)

        if vendor.status == "terminated" and vendor.access.account_count > 0:
            items.append(
                PlanItem(
                    vendor.id,
                    vendor.name,
                    "revoke_access",
                    "P1",
                    vendor.access.account_count,
                    "Contract is terminated and access is still enabled.",
                )
            )

        if (
            vendor.status == "offboarding"
            and vendor.access.last_review_days > policy.offboarding_days_max
        ):
            items.append(
                PlanItem(
                    vendor.id,
                    vendor.name,
                    "complete_offboarding",
                    "P1" if sensitive else "P2",
                    vendor.access.account_count,
                    f"Offboarding has run past {policy.offboarding_days_max} days.",
                )
            )

        if vendor.access.account_count > 0 and not vendor.access.individual_accounts:
            items.append(
                PlanItem(
                    vendor.id,
                    vendor.name,
                    "disable_shared_accounts",
                    "P1" if sensitive else "P2",
                    vendor.access.account_count,
                    "Accounts are not tied to one person.",
                )
            )

        if vendor.access.dormant_accounts > 0:
            items.append(
                PlanItem(
                    vendor.id,
                    vendor.name,
                    "disable_dormant_accounts",
                    "P1" if sensitive else "P2",
                    vendor.access.dormant_accounts,
                    f"{vendor.access.dormant_accounts} account(s) dormant past "
                    f"{policy.dormant_days_max} days.",
                )
            )

        if vendor.access.method == "api_key_shared" and not vendor.contract.dpa_signed:
            items.append(
                PlanItem(
                    vendor.id,
                    vendor.name,
                    "rotate_api_key",
                    "P1",
                    vendor.access.account_count,
                    "One shared key, no operator agreement on file.",
                )
            )

        if (
            vendor.access.method == "bulk_export"
            and not vendor.contract.dpa_signed
            and vendor.data.holds_personal_data
        ):
            items.append(
                PlanItem(
                    vendor.id,
                    vendor.name,
                    "close_bulk_export",
                    "P1" if sensitive else "P2",
                    vendor.access.account_count,
                    "Personal information leaves in bulk with no agreement in place.",
                )
            )

    items.sort(
        key=lambda item: (
            PRIORITY_RANK.get(item.priority, 9),
            ACTION_ORDER.get(item.action, 9),
            item.vendor_name.lower(),
        )
    )
    return items


def empty_state() -> Dict[str, object]:
    return {"tool": "vendorscope", "version": STATE_VERSION, "updated": "", "applied": []}


def load_state(path: str) -> Dict[str, object]:
    if not os.path.exists(path):
        return empty_state()
    with open(path, "r", encoding="utf-8") as handle:
        state = json.load(handle)
    if not isinstance(state, dict) or not isinstance(state.get("applied"), list):
        raise ValueError(f"{path}: not a VendorScope revocation state file")
    if int(state.get("version", 0)) != STATE_VERSION:
        raise ValueError(
            f"{path}: state version {state.get('version')} is not {STATE_VERSION}"
        )
    return state


def _write_state(path: str, state: Dict[str, object]) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)


def apply_plan(
    plan: Sequence[PlanItem],
    state_path: str,
    now: Optional[datetime] = None,
) -> Dict[str, object]:
    moment = now or datetime.now(timezone.utc)
    stamp = moment.astimezone(timezone.utc).isoformat(timespec="seconds")
    state = load_state(state_path)
    applied = list(state["applied"])
    done = {str(entry.get("key")) for entry in applied if isinstance(entry, dict)}
    added: List[str] = []
    for item in plan:
        if item.key in done:
            continue
        applied.append(
            {
                "key": item.key,
                "vendor_id": item.vendor_id,
                "action": item.action,
                "accounts": item.accounts,
                "applied_at": stamp,
            }
        )
        done.add(item.key)
        added.append(item.key)
    state["applied"] = applied
    state["updated"] = stamp
    _write_state(state_path, state)
    return {
        "state_path": state_path,
        "planned": len(plan),
        "added": len(added),
        "already_applied": len(plan) - len(added),
        "total_applied": len(applied),
        "added_keys": added,
        "updated": stamp,
    }


def verify_state(
    plan: Sequence[PlanItem],
    state: Dict[str, object],
    inventory: Inventory,
) -> List[str]:
    """Compare the record with the register.

    Two things can be wrong. A planned item may not be recorded at all
    (outstanding). Or an item may be recorded as done while the register still
    shows the access it was supposed to remove - either the change never
    happened, or the register was never updated, and both mean the evidence
    does not match reality yet.
    """
    problems: List[str] = []
    applied = [entry for entry in state.get("applied", []) if isinstance(entry, dict)]
    done = {str(entry.get("key")) for entry in applied}

    for item in plan:
        if item.key not in done:
            problems.append(
                f"outstanding: {item.vendor_name} - {item.label} "
                f"({item.accounts} account(s)) is planned but not recorded as done"
            )

    for entry in applied:
        vendor_id = str(entry.get("vendor_id"))
        action = str(entry.get("action"))
        try:
            vendor = inventory.by_id(vendor_id)
        except Exception:
            problems.append(
                f"stale: '{vendor_id}' is recorded as revoked but is no longer in the register"
            )
            continue

        if action in ("revoke_access", "complete_offboarding"):
            if vendor.status == "active":
                problems.append(
                    f"unconfirmed: {vendor.name} is recorded as revoked but the register "
                    "still lists it as active"
                )
            elif vendor.access.account_count > 0:
                problems.append(
                    f"unconfirmed: {vendor.name} is recorded as revoked but the register "
                    f"still shows {vendor.access.account_count} account(s) enabled"
                )
        elif action == "disable_dormant_accounts" and vendor.access.dormant_accounts > 0:
            problems.append(
                f"unconfirmed: {vendor.name} is recorded with dormant accounts disabled but "
                f"the register still shows {vendor.access.dormant_accounts}"
            )
        elif (
            action == "disable_shared_accounts"
            and vendor.access.account_count > 0
            and not vendor.access.individual_accounts
        ):
            problems.append(
                f"unconfirmed: {vendor.name} is recorded with named accounts but the register "
                "still shows shared accounts"
            )
    return problems
