"""Shared builders for the tests."""

from __future__ import annotations

import json
import os
from typing import Dict, List, Sequence

from vendorscope.model import (
    Access,
    Contract,
    DataProfile,
    DownstreamController,
    Inventory,
    Vendor,
    inventory_from_dict,
    policy_from_dict,
)


def vendor(
    vendor_id: str = "test-co",
    *,
    name: str = "",
    status: str = "active",
    contract: Contract = None,
    access: Access = None,
    data: DataProfile = None,
    subprocessors: Sequence[str] = (),
    downstream_controllers: Sequence[DownstreamController] = (),
) -> Vendor:
    return Vendor(
        id=vendor_id,
        name=name or vendor_id.replace("-", " ").title(),
        service="test service",
        status=status,
        contract=contract
        or Contract(
            dpa_signed=True,
            breach_notice_hours=24,
            audit_rights=True,
            subprocessors_approved=True,
        ),
        access=access
        or Access(
            method="sso_oauth",
            mfa=True,
            individual_accounts=True,
            account_count=2,
            dormant_accounts=0,
            last_review_days=30,
        ),
        data=data or DataProfile(categories=("contact",), record_estimate=1000),
        subprocessors=tuple(subprocessors),
        downstream_controllers=tuple(downstream_controllers),
    )


def register(
    *vendors: Vendor,
    organisation: str = "Test Organisation (Pty) Ltd",
    **organisation_fields: object,
) -> Inventory:
    fields = {
        "regulator": "Information Regulator (South Africa)",
        "popia_applies": True,
        "gdpr_applies": False,
        "timezone_offset": "+02:00",
    }
    fields.update(organisation_fields)
    return Inventory(organisation=organisation, vendors=tuple(vendors), **fields)


def raw_vendor(vendor_id: str = "raw-co", **overrides) -> Dict[str, object]:
    """A dict shaped like one entry of vendors.json, for validation tests."""
    entry: Dict[str, object] = {
        "id": vendor_id,
        "name": vendor_id.replace("-", " ").title(),
        "service": "test service",
        "status": "active",
        "contract": {
            "dpa_signed": True,
            "dpa_date": "2025-01-01",
            "breach_notice_hours": 24,
            "audit_rights": True,
            "subprocessors_approved": True,
        },
        "access": {
            "method": "sso_oauth",
            "mfa": True,
            "individual_accounts": True,
            "account_count": 2,
            "dormant_accounts": 0,
            "last_review_days": 30,
        },
        "data": {
            "categories": ["contact"],
            "record_estimate": 1000,
            "special_personal": False,
            "cross_border": [],
        },
        "subprocessors": [],
    }
    entry.update(overrides)
    return entry


def raw_inventory(*vendors: Dict[str, object], **organisation: object) -> Dict[str, object]:
    org = {"name": "Test Organisation (Pty) Ltd", "timezone_offset": "+02:00"}
    org.update(organisation)
    return {"organisation": org, "vendors": list(vendors)}


def policy(**overrides):
    return policy_from_dict(overrides or {})


def write_json(directory: str, name: str, payload: object) -> str:
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle)
    return path


def demo_inventory_path() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "data", "demo", "vendors.json")


def demo_policy_path() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(os.path.dirname(here), "data", "demo", "policy.json")
