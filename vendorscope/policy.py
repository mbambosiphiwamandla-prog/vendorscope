"""Policy evaluation: register in, prioritised findings out.

A finding is a fact about one vendor plus the clause or control it breaks, so
the same output can be read by an engineer ("disable those accounts") and by
whoever owns the compliance file ("this is the s21 operator duty").
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .model import ACCESS_METHOD_LABELS, Inventory, Policy, Vendor

PRIORITY_RANK: Dict[str, int] = {"P1": 0, "P2": 1, "P3": 2}

# Each rule names the obligations it lands on. Keeping this next to the rule
# means a finding can never drift away from the clause it is supposed to prove.
CONTROLS: Dict[str, Tuple[str, ...]] = {
    "R1": ("POPIA s21(1)", "POPIA s19(1)", "ISO 27001 A.5.19", "NIST CSF GV.SC-07"),
    "R2": ("POPIA s19(2)(b)", "POPIA s21(2)", "ISO 27001 A.5.18", "NIST CSF PR.AA-05"),
    "R3": ("POPIA s19(1)", "POPIA s21(1)", "ISO 27001 A.5.17", "NIST CSF PR.AA-01"),
    "R4": ("POPIA s19(1)", "POPIA s21(1)", "ISO 27001 A.8.5", "NIST CSF PR.AA-03"),
    "R5": ("POPIA s21(1)", "POPIA s21(2)", "ISO 27001 A.5.20", "NIST CSF GV.SC-05"),
    "R6": ("POPIA s21(2)", "POPIA s22(2)", "ISO 27001 A.5.20", "NIST CSF GV.SC-06"),
    "R7": ("POPIA s19(1)", "POPIA s21(1)", "ISO 27001 A.5.22", "NIST CSF GV.SC-04"),
    "R8": ("POPIA s21(1)", "POPIA s72(1)", "ISO 27001 A.5.21", "NIST CSF GV.SC-05"),
    "R9": ("POPIA s72(1)", "POPIA s19(1)", "ISO 27001 A.5.14", "NIST CSF GV.SC-08"),
    "R10": ("POPIA s21(1)", "POPIA s19(1)", "ISO 27001 A.5.22", "NIST CSF GV.SC-04"),
    "R11": ("POPIA s19(1)", "POPIA s21(1)", "ISO 27001 A.5.14", "NIST CSF PR.DS-05"),
    "R12": ("POPIA s21(1)", "POPIA s19(1)", "ISO 27001 A.5.19", "NIST CSF GV.SC-07"),
}


@dataclass
class Finding:
    rule: str
    vendor_id: str
    vendor_name: str
    priority: str
    title: str
    detail: str
    controls: Tuple[str, ...] = ()
    evidence: Dict[str, object] = field(default_factory=dict)
    id: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {
            "id": self.id,
            "rule": self.rule,
            "priority": self.priority,
            "vendor_id": self.vendor_id,
            "vendor_name": self.vendor_name,
            "title": self.title,
            "detail": self.detail,
            "controls": list(self.controls),
            "evidence": dict(self.evidence),
        }


def _finding(
    rule: str,
    vendor: Vendor,
    priority: str,
    title: str,
    detail: str,
    **evidence: object,
) -> Finding:
    return Finding(
        rule=rule,
        vendor_id=vendor.id,
        vendor_name=vendor.name,
        priority=priority,
        title=title,
        detail=detail,
        controls=CONTROLS.get(rule, ()),
        evidence=dict(evidence),
    )


def _personal(vendor: Vendor) -> bool:
    return vendor.data.holds_personal_data


def _sensitive(vendor: Vendor) -> bool:
    """Financial or special personal information: escalate one priority."""
    return vendor.data.has_special or "financial" in vendor.data.categories


def evaluate_vendor(vendor: Vendor, policy: Policy) -> List[Finding]:
    findings: List[Finding] = []
    special = vendor.data.has_special
    sensitive = _sensitive(vendor)

    # R1 - terminated contract, access still live.
    if vendor.status == "terminated" and vendor.access.account_count > 0:
        findings.append(
            _finding(
                "R1",
                vendor,
                "P1",
                "Vendor access is still live after the contract ended",
                f"{vendor.access.account_count} account(s) on the "
                f"{vendor.access.label} path remain enabled for a terminated vendor.",
                accounts=vendor.access.account_count,
                method=vendor.access.method,
            )
        )

    # R2 - dormant accounts.
    if vendor.access.dormant_accounts > 0:
        findings.append(
            _finding(
                "R2",
                vendor,
                "P1" if special else "P2",
                "Dormant vendor accounts are still enabled",
                f"{vendor.access.dormant_accounts} of {vendor.access.account_count} "
                f"account(s) have not been used in over {policy.dormant_days_max} days.",
                dormant_accounts=vendor.access.dormant_accounts,
                accounts=vendor.access.account_count,
            )
        )

    # R3 - shared credentials.
    if vendor.access.account_count > 0 and not vendor.access.individual_accounts:
        findings.append(
            _finding(
                "R3",
                vendor,
                "P1" if sensitive else "P2",
                "Vendor access uses shared accounts",
                f"{vendor.access.account_count} account(s) are not tied to one person, "
                "so access cannot be attributed or revoked per individual.",
                accounts=vendor.access.account_count,
                method=vendor.access.method,
            )
        )

    # R4 - MFA missing.
    if _personal(vendor) and vendor.access.account_count > 0 and not vendor.access.mfa:
        findings.append(
            _finding(
                "R4",
                vendor,
                "P1" if sensitive else "P2",
                "No multi-factor authentication on vendor access",
                f"{vendor.name} reaches {', '.join(vendor.data.categories)} through a "
                f"{vendor.access.label} path with MFA off.",
                method=vendor.access.method,
                categories=list(vendor.data.categories),
            )
        )

    # R5 - no operator agreement.
    if _personal(vendor) and not vendor.contract.dpa_signed:
        findings.append(
            _finding(
                "R5",
                vendor,
                "P1",
                "No signed operator agreement",
                "The vendor processes personal information for the organisation with no "
                "s21 operator agreement on file, so the s19 safeguards and s21(2) "
                "notification duty are unenforceable.",
                categories=list(vendor.data.categories),
            )
        )

    # R6 - breach notification window.
    if _personal(vendor):
        if vendor.contract.breach_notice_hours is None:
            findings.append(
                _finding(
                    "R6",
                    vendor,
                    "P2",
                    "No breach notification window agreed",
                    "Nothing in the contract requires the vendor to tell the organisation "
                    "when it is compromised; POPIA s21(2) puts that duty on the operator "
                    "anyway.",
                    breach_notice_hours=None,
                )
            )
        elif vendor.contract.breach_notice_hours > policy.breach_notice_hours_max:
            findings.append(
                _finding(
                    "R6",
                    vendor,
                    "P2",
                    "Breach notification window is too slow",
                    f"The contract allows {vendor.contract.breach_notice_hours} hours; "
                    f"policy allows {policy.breach_notice_hours_max}. The s22 clock starts "
                    "when the organisation discovers the compromise, not when the vendor "
                    "finishes its investigation.",
                    breach_notice_hours=vendor.contract.breach_notice_hours,
                    policy_max=policy.breach_notice_hours_max,
                )
            )

    # R7 - access review overdue.
    if vendor.access.last_review_days > policy.review_days_max:
        findings.append(
            _finding(
                "R7",
                vendor,
                "P2",
                "Access review is overdue",
                f"Last reviewed {vendor.access.last_review_days} days ago; policy requires "
                f"a review every {policy.review_days_max} days.",
                last_review_days=vendor.access.last_review_days,
                policy_max=policy.review_days_max,
            )
        )

    # R8 - unapproved subprocessors.
    if vendor.subprocessors and not vendor.contract.subprocessors_approved:
        findings.append(
            _finding(
                "R8",
                vendor,
                "P2",
                "Subprocessors were never approved",
                f"{vendor.name} passes data to {', '.join(vendor.subprocessors)} with no "
                "recorded approval, so the fourth party is outside the s21 chain.",
                subprocessors=list(vendor.subprocessors),
            )
        )

    # R9 - transborder transfer with no assessment.
    if vendor.data.cross_border:
        findings.append(
            _finding(
                "R9",
                vendor,
                "P2",
                "Transborder transfer has no recorded assessment",
                f"Data reaches {', '.join(vendor.data.cross_border)}. POPIA s72 requires "
                "adequate protection or one of the listed grounds before the transfer, "
                "and the register holds no assessment for it.",
                cross_border=list(vendor.data.cross_border),
            )
        )

    # R10 - no audit rights where special personal information is in scope.
    if special and policy.require_audit_rights_for_special and not vendor.contract.audit_rights:
        findings.append(
            _finding(
                "R10",
                vendor,
                "P3",
                "No right to audit a vendor holding special personal information",
                "The contract gives no assessment or audit right, so the s19 safeguards "
                "cannot be verified.",
                categories=list(vendor.data.categories),
            )
        )

    # R11 - bulk movement of a large volume.
    if (
        vendor.access.method in ("bulk_export", "db_read_replica")
        and vendor.data.record_estimate > policy.max_records_without_approval
    ):
        findings.append(
            _finding(
                "R11",
                vendor,
                "P1" if special else "P2",
                "Large volume moves through an unattended path",
                f"{vendor.data.record_estimate:,} records on a {vendor.access.label} path, "
                f"above the {policy.max_records_without_approval:,}-record limit for "
                "unattended access.",
                record_estimate=vendor.data.record_estimate,
                method=vendor.access.method,
            )
        )

    # R12 - offboarding has stalled.
    if vendor.status == "offboarding" and vendor.access.last_review_days > policy.offboarding_days_max:
        findings.append(
            _finding(
                "R12",
                vendor,
                "P2",
                "Offboarding has stalled",
                f"{vendor.name} has been offboarding for at least "
                f"{vendor.access.last_review_days} days (policy allows "
                f"{policy.offboarding_days_max}) and {vendor.access.account_count} "
                "account(s) are still enabled.",
                last_review_days=vendor.access.last_review_days,
                accounts=vendor.access.account_count,
            )
        )

    return findings


def evaluate(inventory: Inventory, policy: Policy) -> List[Finding]:
    findings: List[Finding] = []
    for vendor in inventory.vendors:
        findings.extend(evaluate_vendor(vendor, policy))
    findings.sort(
        key=lambda finding: (
            PRIORITY_RANK.get(finding.priority, 9),
            finding.vendor_name.lower(),
            finding.rule,
        )
    )
    for index, finding in enumerate(findings, start=1):
        finding.id = f"F-{index:03d}"
    return findings


def priority_counts(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {"P1": 0, "P2": 0, "P3": 0}
    for finding in findings:
        counts[finding.priority] = counts.get(finding.priority, 0) + 1
    return counts
