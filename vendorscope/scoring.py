"""Risk scoring.

Every vendor gets a 0-100 score built from named factors, and every factor
carries the evidence that earned its points. Nothing is scored by a black box:
``vendorscope audit --format json`` prints the whole sum.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from . import graph as graph_mod
from .model import (
    ACCESS_METHOD_LABELS,
    SPECIAL_CATEGORIES,
    Inventory,
    Policy,
    Vendor,
)

CATEGORY_POINTS: Dict[str, int] = {
    "health": 18,
    "biometric": 20,
    "children": 20,
    "credentials": 16,
    "financial": 14,
    "identity": 10,
    "location": 6,
    "employment": 5,
    "contact": 4,
}

ACCESS_POINTS: Dict[str, int] = {
    "db_read_replica": 18,
    "bulk_export": 15,
    "api_key_shared": 14,
    "support_remote_session": 12,
    "manual_email": 8,
    "sso_oauth": 4,
}

# Default ceiling for each factor. A policy can override any of these through
# its "weights" block, which is how an organisation with different risk
# appetite makes the same register score differently.
DEFAULT_WEIGHTS: Dict[str, int] = {
    "data_sensitivity": 25,
    "special_personal": 8,
    "access_method": 18,
    "shared_accounts": 10,
    "no_mfa": 12,
    "dormant_accounts": 6,
    "review_overdue": 6,
    "no_dpa": 15,
    "slow_breach_notice": 8,
    "no_audit_rights": 5,
    "unapproved_subprocessors": 8,
    "volume": 10,
    "inherited_special": 10,
    "cross_border": 6,
    "terminated_with_access": 25,
}


@dataclass
class ScoreResult:
    vendor_id: str
    vendor_name: str
    status: str
    score: int
    band: str
    factors: List[Dict[str, object]] = field(default_factory=list)

    @property
    def top_factor(self) -> Optional[Dict[str, object]]:
        if not self.factors:
            return None
        return max(self.factors, key=lambda factor: int(factor["points"]))

    def as_dict(self) -> Dict[str, object]:
        return {
            "vendor_id": self.vendor_id,
            "vendor_name": self.vendor_name,
            "status": self.status,
            "score": self.score,
            "band": self.band,
            "factors": [dict(factor) for factor in self.factors],
        }


def _capped(points: int, cap: int) -> int:
    return max(0, min(int(points), int(cap)))


def score_vendor(
    vendor: Vendor,
    policy: Policy,
    inherited_special: bool = False,
    inherited_categories: Sequence[str] = (),
) -> ScoreResult:
    factors: List[Dict[str, object]] = []

    def add(key: str, label: str, points: int, evidence: str) -> None:
        value = int(points)
        if value > 0:
            factors.append(
                {"id": key, "label": label, "points": value, "evidence": evidence}
            )

    categories = tuple(sorted(vendor.data.categories))
    has_personal = bool(categories)

    if categories:
        raw = sum(CATEGORY_POINTS.get(category, 0) for category in categories)
        add(
            "data_sensitivity",
            "Personal information the vendor can reach",
            _capped(raw, policy.weight("data_sensitivity", DEFAULT_WEIGHTS["data_sensitivity"])),
            ", ".join(categories),
        )

    if vendor.data.has_special:
        special = sorted(set(categories) & set(SPECIAL_CATEGORIES))
        if not special and vendor.data.special_personal:
            special = ["flagged special_personal"]
        add(
            "special_personal",
            "Special personal information in scope (POPIA s26-s27)",
            policy.weight("special_personal", DEFAULT_WEIGHTS["special_personal"]),
            ", ".join(special),
        )

    add(
        "access_method",
        "Access path: " + ACCESS_METHOD_LABELS.get(vendor.access.method, vendor.access.method),
        _capped(
            ACCESS_POINTS.get(vendor.access.method, 0),
            policy.weight("access_method", DEFAULT_WEIGHTS["access_method"]),
        ),
        vendor.access.method,
    )

    if vendor.access.account_count > 0 and not vendor.access.individual_accounts:
        add(
            "shared_accounts",
            "Shared or generic accounts",
            policy.weight("shared_accounts", DEFAULT_WEIGHTS["shared_accounts"]),
            f"{vendor.access.account_count} account(s), none tied to one person",
        )

    if has_personal and vendor.access.account_count > 0 and not vendor.access.mfa:
        add(
            "no_mfa",
            "No multi-factor authentication",
            policy.weight("no_mfa", DEFAULT_WEIGHTS["no_mfa"]),
            "MFA is off for a vendor that can reach personal information",
        )

    if vendor.access.dormant_accounts > 0:
        add(
            "dormant_accounts",
            "Dormant accounts still enabled",
            _capped(
                2 * vendor.access.dormant_accounts,
                policy.weight("dormant_accounts", DEFAULT_WEIGHTS["dormant_accounts"]),
            ),
            f"{vendor.access.dormant_accounts} dormant of {vendor.access.account_count}",
        )

    if vendor.access.last_review_days > policy.review_days_max:
        add(
            "review_overdue",
            "Access review overdue",
            policy.weight("review_overdue", DEFAULT_WEIGHTS["review_overdue"]),
            f"last reviewed {vendor.access.last_review_days} days ago "
            f"(policy max {policy.review_days_max})",
        )

    if has_personal and not vendor.contract.dpa_signed:
        add(
            "no_dpa",
            "No signed operator agreement (POPIA s21)",
            policy.weight("no_dpa", DEFAULT_WEIGHTS["no_dpa"]),
            "dpa_signed is false while the vendor can reach personal information",
        )

    if vendor.contract.breach_notice_hours is None:
        add(
            "slow_breach_notice",
            "No breach notification window agreed",
            policy.weight("slow_breach_notice", DEFAULT_WEIGHTS["slow_breach_notice"]),
            "breach_notice_hours is not set",
        )
    elif vendor.contract.breach_notice_hours > policy.breach_notice_hours_max:
        add(
            "slow_breach_notice",
            "Breach notification window too slow",
            policy.weight("slow_breach_notice", DEFAULT_WEIGHTS["slow_breach_notice"]),
            f"{vendor.contract.breach_notice_hours}h agreed "
            f"(policy max {policy.breach_notice_hours_max}h)",
        )

    if has_personal and not vendor.contract.audit_rights:
        add(
            "no_audit_rights",
            "No audit or assessment rights",
            policy.weight("no_audit_rights", DEFAULT_WEIGHTS["no_audit_rights"]),
            "the contract gives no right to assess the vendor",
        )

    if vendor.subprocessors and not vendor.contract.subprocessors_approved:
        add(
            "unapproved_subprocessors",
            "Subprocessors not approved",
            policy.weight(
                "unapproved_subprocessors", DEFAULT_WEIGHTS["unapproved_subprocessors"]
            ),
            ", ".join(vendor.subprocessors),
        )

    if vendor.data.record_estimate > 0:
        add(
            "volume",
            "Volume of records in reach",
            _capped(
                math.floor(math.log10(vendor.data.record_estimate) * 2),
                policy.weight("volume", DEFAULT_WEIGHTS["volume"]),
            ),
            f"{vendor.data.record_estimate:,} records",
        )

    if inherited_special and not vendor.data.has_special:
        add(
            "inherited_special",
            "Reaches special personal information through a subprocessor",
            policy.weight("inherited_special", DEFAULT_WEIGHTS["inherited_special"]),
            ", ".join(sorted(inherited_categories)) or "inherited from a fourth party",
        )

    if vendor.data.cross_border:
        add(
            "cross_border",
            "Transborder transfer (POPIA s72)",
            policy.weight("cross_border", DEFAULT_WEIGHTS["cross_border"]),
            ", ".join(vendor.data.cross_border),
        )

    if vendor.status == "terminated" and vendor.access.account_count > 0:
        add(
            "terminated_with_access",
            "Access still live after termination",
            policy.weight(
                "terminated_with_access", DEFAULT_WEIGHTS["terminated_with_access"]
            ),
            f"{vendor.access.account_count} account(s) on a terminated contract",
        )

    score = min(100, sum(int(factor["points"]) for factor in factors))
    return ScoreResult(
        vendor_id=vendor.id,
        vendor_name=vendor.name,
        status=vendor.status,
        score=score,
        band=policy.band(score),
        factors=factors,
    )


def score_inventory(inventory: Inventory, policy: Policy) -> List[ScoreResult]:
    results: List[ScoreResult] = []
    for vendor in inventory.vendors:
        inherited = graph_mod.inherited_categories(inventory, vendor.id)
        results.append(
            score_vendor(
                vendor,
                policy,
                inherited_special=any(
                    category in SPECIAL_CATEGORIES for category in inherited
                ),
                inherited_categories=inherited,
            )
        )
    results.sort(key=lambda result: (-result.score, result.vendor_name.lower()))
    return results


def band_counts(results: Sequence[ScoreResult]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for result in results:
        counts[result.band] = counts.get(result.band, 0) + 1
    return counts
