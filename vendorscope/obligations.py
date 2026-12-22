"""Breach drill: one vendor compromised, everything that follows from it.

The output is deliberately boring and specific: which data, how many records,
which duty, which clause, who owns it, and the date it is due. POPIA sets no
fixed hour count, so the date comes from the organisation's own SLA and the
clause text is printed next to it rather than dressed up as statute.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from . import graph as graph_mod
from .model import Inventory, Policy, SPECIAL_CATEGORIES, Vendor, offset_timezone


def parse_instant(value: object, default_offset: str = "+02:00") -> datetime:
    """Read an ISO 8601 date-time; a naive value gets the register's offset."""
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value).strip()
        if not text:
            raise ValueError("discovery time is empty")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(
                f"could not read '{value}' as an ISO 8601 date-time "
                "(try 2026-12-18T09:00+02:00)"
            ) from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=offset_timezone(default_offset))
    return moment


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="minutes")


@dataclass
class BlastResult:
    vendor_id: str
    vendor_name: str
    discovered: str
    categories: Tuple[str, ...]
    inherited_categories: Tuple[str, ...]
    direct_records: int
    downstream: List[Dict[str, object]] = field(default_factory=list)
    downstream_records: int = 0
    total_records: int = 0
    special_personal: bool = False
    obligations: List[Dict[str, object]] = field(default_factory=list)
    checklist: List[Dict[str, object]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, object]:
        return {
            "vendor_id": self.vendor_id,
            "vendor_name": self.vendor_name,
            "discovered": self.discovered,
            "categories": list(self.categories),
            "inherited_categories": list(self.inherited_categories),
            "special_personal": self.special_personal,
            "records": {
                "direct": self.direct_records,
                "downstream": self.downstream_records,
                "total": self.total_records,
            },
            "downstream_controllers": [dict(item) for item in self.downstream],
            "obligations": [dict(item) for item in self.obligations],
            "notification_checklist": [dict(item) for item in self.checklist],
            "notes": list(self.notes),
        }


CHECKLIST: Tuple[Tuple[str, str, str], ...] = (
    ("C1", "Description of the possible consequences of the compromise", "POPIA s22(5)(a)", "Regulator form Part C(j)"),
    ("C2", "Measures taken, or intended, to address the compromise", "POPIA s22(5)(b)", "Regulator form Part C(k) and Part D"),
    ("C3", "Recommendation to the data subject on limiting the harm", "POPIA s22(5)(c)", "Regulator form Part C(l)"),
    ("C4", "Identity of the unauthorised person, if known", "POPIA s22(5)(d)", "Regulator form Part C(m)"),
    ("C5", "Type of personal information and number of data subjects affected", "POPIA s22(5)", "Regulator form Part C(g) and C(h)"),
    ("C6", "Date of the compromise and date it was reported", "POPIA s22(2)", "Regulator form Part C(b) and C(c)"),
    ("C7", "Method used to notify the data subjects", "POPIA s22(4)", "Regulator form Part C(i)"),
    ("C8", "Reason for any delay in notifying", "POPIA s22(2) and s22(3)", "Regulator form Part C(d)"),
    ("C9", "Responsible party and information officer details", "POPIA s22(1)", "Regulator form Part A"),
    ("C10", "Signed declaration that the notification is accurate", "Regulator guideline on s22 notifications", "Regulator form Part E"),
)


def blast_radius(
    inventory: Inventory,
    vendor_id: str,
    discovered: object,
    policy: Policy,
) -> BlastResult:
    vendor: Vendor = inventory.by_id(vendor_id)
    when = parse_instant(discovered, inventory.timezone_offset)
    sla_due = when + timedelta(hours=policy.internal_breach_sla_hours)

    categories = tuple(sorted(vendor.data.categories))
    inherited = graph_mod.inherited_categories(inventory, vendor_id)

    downstream: List[Dict[str, object]] = []
    for controller in vendor.downstream_controllers:
        downstream.append(
            {
                "name": controller.name,
                "relationship": controller.relationship,
                "data_categories": list(controller.data_categories),
                "record_estimate": controller.record_estimate,
            }
        )
    downstream_records = sum(int(item["record_estimate"]) for item in downstream)
    total_records = vendor.data.record_estimate + downstream_records

    special = vendor.data.has_special or any(
        category in SPECIAL_CATEGORIES for category in inherited
    )

    obligations: List[Dict[str, object]] = []

    obligations.append(
        {
            "id": "OB-1",
            "title": "Notify the Information Regulator",
            "basis": "POPIA s22(1)(a) with s22(2)",
            "owner": "Information Officer",
            "due": _iso(sla_due),
            "window": f"{policy.internal_breach_sla_hours}h internal SLA",
            "status": "required",
            "notes": (
                "POPIA sets no fixed hour count: notify as soon as reasonably possible "
                "after discovery. The date shown is this organisation's own SLA, not a "
                "statutory deadline. An investigation does not have to be finished first."
            ),
        }
    )
    obligations.append(
        {
            "id": "OB-2",
            "title": "Notify the affected data subjects in writing",
            "basis": "POPIA s22(1)(b), s22(4), s22(5)",
            "owner": "Information Officer",
            "due": _iso(sla_due),
            "window": f"{policy.internal_breach_sla_hours}h internal SLA",
            "status": "required",
            "notes": (
                "Written notice by post, email, a prominent website notice, the news "
                "media, or as the Regulator directs. It must carry the s22(5) content "
                "in the checklist below, and may only be delayed where a public body "
                "or the Regulator decides notice would impede a criminal investigation."
            ),
        }
    )

    if vendor.contract.breach_notice_hours is None:
        operator_due = when
        operator_window = "immediately (POPIA s21(2)); no window is agreed in the contract"
        operator_note = (
            "The contract is silent, so the only obligation on the vendor is the "
            "statutory one: tell the organisation immediately. Get a written window "
            "into the next version of the agreement."
        )
    else:
        operator_due = when + timedelta(hours=vendor.contract.breach_notice_hours)
        operator_window = f"{vendor.contract.breach_notice_hours}h agreed in the contract"
        operator_note = (
            "POPIA s21(2) requires the operator to tell the responsible party "
            "immediately; the contract window is the enforceable version of that."
        )
    obligations.append(
        {
            "id": "OB-3",
            "title": f"Get the written breach report from {vendor.name}",
            "basis": "POPIA s21(2)",
            "owner": "Vendor manager",
            "due": _iso(operator_due),
            "window": operator_window,
            "status": "required",
            "notes": operator_note,
        }
    )

    if vendor.data.cross_border:
        obligations.append(
            {
                "id": "OB-4",
                "title": "Re-check the transborder transfer assessment",
                "basis": "POPIA s72(1)",
                "owner": "Information Officer",
                "due": _iso(sla_due),
                "window": "before the notification goes out",
                "status": "required",
                "notes": (
                    f"Data reaches {', '.join(vendor.data.cross_border)}. The s72 ground "
                    "relied on for the transfer belongs in the notification file."
                ),
            }
        )

    if inventory.gdpr_applies:
        obligations.append(
            {
                "id": "OB-5",
                "title": "Notify the supervisory authority (GDPR)",
                "basis": "GDPR Article 33(1)",
                "owner": "Data Protection Officer",
                "due": _iso(when + timedelta(hours=72)),
                "window": "72h statutory",
                "status": "required",
                "notes": (
                    "Where the organisation has EU data subjects, Article 33 fixes 72 "
                    "hours from awareness. Article 34 notice to data subjects follows "
                    "where the risk is high."
                ),
            }
        )

    obligations.append(
        {
            "id": "OB-6",
            "title": "Expect a direction to publicise the compromise",
            "basis": "POPIA s22(6)",
            "owner": "Information Officer",
            "due": "",
            "window": "if the Regulator directs",
            "status": "conditional",
            "notes": (
                "The Regulator may direct the organisation to publicise the compromise "
                "in any manner it specifies."
            ),
        }
    )

    checklist = [
        {
            "id": item_id,
            "item": item,
            "basis": basis,
            "where": where,
            "done": False,
        }
        for item_id, item, basis, where in CHECKLIST
    ]

    notes: List[str] = [
        "A compromise at the operator is the responsible party's compromise: the "
        f"notification duty sits with {inventory.organisation}, not with the vendor.",
    ]
    if vendor.is_shared_platform:
        notes.append(
            f"{vendor.name} is a shared platform: {len(downstream)} downstream "
            "controller(s) are exposed through the same incident, and each one has its "
            "own notification duty for its own data subjects."
        )
    if inherited:
        notes.append(
            "Fourth parties also hold data on this path: "
            + ", ".join(graph_mod.subprocessor_closure(inventory, vendor_id))
            + "."
        )
    if not categories and not downstream:
        notes.append(
            "No personal information is recorded against this vendor, so s22 is not "
            "engaged on the register as it stands. That is a claim to verify, not a "
            "conclusion: check the vendor's own data flows before relying on it."
        )

    return BlastResult(
        vendor_id=vendor.id,
        vendor_name=vendor.name,
        discovered=_iso(when),
        categories=categories,
        inherited_categories=inherited,
        direct_records=vendor.data.record_estimate,
        downstream=downstream,
        downstream_records=downstream_records,
        total_records=total_records,
        special_personal=special,
        obligations=obligations,
        checklist=checklist,
        notes=notes,
    )
