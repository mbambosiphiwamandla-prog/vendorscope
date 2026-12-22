"""Rendering: console text, JSON, SARIF and one self-contained HTML report."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence

from .model import ACCESS_METHOD_LABELS, Inventory, Policy, offset_timezone
from .obligations import BlastResult
from .policy import Finding, priority_counts
from .revoke import PlanItem
from .scoring import ScoreResult, band_counts

BAND_COLOURS: Dict[str, str] = {
    "critical": "#b42318",
    "high": "#d97706",
    "medium": "#0e7490",
    "low": "#3f6212",
}

PRIORITY_COLOURS: Dict[str, str] = {
    "P1": "#b42318",
    "P2": "#d97706",
    "P3": "#0e7490",
}


# --------------------------------------------------------------------------
# payload
# --------------------------------------------------------------------------


def audit_payload(
    inventory: Inventory,
    policy: Policy,
    results: Sequence[ScoreResult],
    findings: Sequence[Finding],
    generated_at: Optional[str] = None,
) -> Dict[str, object]:
    stamp = generated_at or datetime.now(
        offset_timezone(inventory.timezone_offset)
    ).isoformat(timespec="seconds")
    scores = [result.score for result in results]
    vendors = []
    for result in results:
        vendor = inventory.by_id(result.vendor_id)
        entry = result.as_dict()
        entry.update(
            {
                "service": vendor.service,
                "access": {
                    "method": vendor.access.method,
                    "label": vendor.access.label,
                    "mfa": vendor.access.mfa,
                    "individual_accounts": vendor.access.individual_accounts,
                    "account_count": vendor.access.account_count,
                    "dormant_accounts": vendor.access.dormant_accounts,
                    "last_review_days": vendor.access.last_review_days,
                },
                "contract": {
                    "dpa_signed": vendor.contract.dpa_signed,
                    "breach_notice_hours": vendor.contract.breach_notice_hours,
                    "audit_rights": vendor.contract.audit_rights,
                    "subprocessors_approved": vendor.contract.subprocessors_approved,
                },
                "data": {
                    "categories": list(vendor.data.categories),
                    "record_estimate": vendor.data.record_estimate,
                    "special_personal": vendor.data.has_special,
                    "cross_border": list(vendor.data.cross_border),
                },
                "subprocessors": list(vendor.subprocessors),
                "downstream_controllers": len(vendor.downstream_controllers),
            }
        )
        vendors.append(entry)

    return {
        "tool": "vendorscope",
        "generated_at": stamp,
        "organisation": inventory.organisation,
        "regulator": inventory.regulator,
        "popia_applies": inventory.popia_applies,
        "gdpr_applies": inventory.gdpr_applies,
        "sources": {"inventory": inventory.source, "policy": policy.source},
        "summary": {
            "vendors": len(results),
            "by_band": band_counts(results),
            "findings": priority_counts(findings),
            "findings_total": len(findings),
            "max_score": max(scores) if scores else 0,
            "mean_score": round(sum(scores) / len(scores), 1) if scores else 0.0,
            "vendors_with_personal_data": sum(
                1 for vendor in inventory.vendors if vendor.data.holds_personal_data
            ),
            "vendors_with_special_personal_data": sum(
                1 for vendor in inventory.vendors if vendor.data.has_special
            ),
            "records_in_reach": sum(
                vendor.data.record_estimate for vendor in inventory.vendors
            ),
        },
        "vendors": vendors,
        "findings": [finding.as_dict() for finding in findings],
    }


def to_json(payload: Dict[str, object]) -> str:
    return json.dumps(payload, indent=2, sort_keys=False)


def to_sarif(inventory: Inventory, findings: Sequence[Finding]) -> Dict[str, object]:
    rules: List[Dict[str, object]] = []
    seen: Dict[str, int] = {}
    for finding in findings:
        if finding.rule in seen:
            continue
        seen[finding.rule] = len(rules)
        rules.append(
            {
                "id": finding.rule,
                "name": finding.rule,
                "shortDescription": {"text": finding.title},
                "properties": {
                    "priority": finding.priority,
                    "controls": list(finding.controls),
                    "tags": ["third-party", "popia", "supplier-risk"],
                },
            }
        )

    level = {"P1": "error", "P2": "warning", "P3": "note"}
    results = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule,
                "ruleIndex": seen[finding.rule],
                "level": level.get(finding.priority, "note"),
                "message": {
                    "text": f"[{finding.priority}] {finding.vendor_name}: {finding.detail}"
                },
                "logicalLocations": [
                    {
                        "name": finding.vendor_name,
                        "kind": "resource",
                        "fullyQualifiedName": f"vendor/{finding.vendor_id}",
                    }
                ],
                "properties": {
                    "findingId": finding.id,
                    "priority": finding.priority,
                    "controls": list(finding.controls),
                    "evidence": finding.evidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VendorScope",
                        "informationUri": "https://github.com/mbambosiphiwamandla-prog/vendorscope",
                        "rules": rules,
                    }
                },
                "properties": {"organisation": inventory.organisation},
                "results": results,
            }
        ],
    }


# --------------------------------------------------------------------------
# console text
# --------------------------------------------------------------------------


def _pad(text: str, width: int) -> str:
    text = str(text)
    return text if len(text) <= width else text[: width - 1] + "…"


def _col(text: object, width: int) -> str:
    """One table cell: truncated to fit, always followed by a space."""
    return _pad(text, width - 1).ljust(width)


def audit_text(payload: Dict[str, object]) -> str:
    summary = payload["summary"]
    lines: List[str] = []
    lines.append(f"VendorScope - {payload['organisation']}")
    lines.append(f"Register: {payload['sources']['inventory']}   Policy: {payload['sources']['policy']}")
    bands = summary["by_band"]
    findings = summary["findings"]
    lines.append("")
    lines.append(
        f"{summary['vendors']} vendors: "
        + ", ".join(
            f"{bands.get(name, 0)} {name}" for name in ("critical", "high", "medium", "low")
        )
        + f"   mean score {summary['mean_score']}"
    )
    lines.append(
        f"{summary['findings_total']} findings: "
        f"{findings['P1']} P1, {findings['P2']} P2, {findings['P3']} P3"
        f"   records in reach {summary['records_in_reach']:,}"
    )
    lines.append("")
    header = f"{'SCORE':>5}  {'BAND':<8}  {'VENDOR':<31} {'ACCESS':<29} {'RECORDS':>9}  TOP FACTOR"
    lines.append(header)
    lines.append("-" * len(header))
    for vendor in payload["vendors"]:
        top_label = ""
        if vendor["factors"]:
            # The data-sensitivity factor is on almost every vendor, so lead
            # with the most expensive factor that actually distinguishes it.
            others = [
                factor
                for factor in vendor["factors"]
                if factor["id"] != "data_sensitivity"
            ]
            top = max(others or vendor["factors"], key=lambda factor: int(factor["points"]))
            top_label = f"{top['label']} ({top['points']})"
        lines.append(
            f"{vendor['score']:>5}  {vendor['band']:<8}  {_col(vendor['vendor_name'], 31)} "
            f"{_col(vendor['access']['label'], 29)} "
            f"{vendor['data']['record_estimate']:>9,}  {top_label}"
        )
    if payload["findings"]:
        lines.append("")
        lines.append("FINDINGS")
        for finding in payload["findings"]:
            lines.append(
                f"  {finding['id']}  {finding['priority']}  {finding['vendor_name']}: "
                f"{finding['title']}"
            )
            lines.append(f"        {finding['detail']}")
            lines.append(f"        {'; '.join(finding['controls'])}")
    return "\n".join(lines)


def blast_text(result: BlastResult) -> str:
    lines = [
        f"BREACH DRILL - {result.vendor_name}",
        f"Discovered {result.discovered}",
        f"Data in scope: {', '.join(result.categories) or 'none recorded'}"
        + (
            f"   (also reaches {', '.join(result.inherited_categories)} through fourth parties)"
            if result.inherited_categories
            else ""
        ),
        f"Records: {result.direct_records:,} direct + {result.downstream_records:,} downstream "
        f"= {result.total_records:,}",
        f"Special personal information: {'yes' if result.special_personal else 'no'}",
    ]
    if result.downstream:
        lines.append("")
        lines.append("DOWNSTREAM CONTROLLERS")
        for item in result.downstream:
            lines.append(
                f"  {item['name']}  {item['record_estimate']:,} records  "
                f"({', '.join(item['data_categories'])})"
            )
    lines.append("")
    lines.append("OBLIGATIONS")
    for obligation in result.obligations:
        due = obligation["due"] or "as directed"
        lines.append(
            f"  {obligation['id']}  {obligation['title']}"
        )
        lines.append(
            f"        due {due}   {obligation['window']}   {obligation['basis']}"
            f"   owner: {obligation['owner']}"
        )
        lines.append(f"        {obligation['notes']}")
    lines.append("")
    lines.append(f"NOTIFICATION CHECKLIST ({len(result.checklist)} items)")
    for item in result.checklist:
        lines.append(f"  {item['id']:<4} {item['item']}  [{item['basis']}]")
    if result.notes:
        lines.append("")
        lines.append("NOTES")
        for note in result.notes:
            lines.append(f"  - {note}")
    return "\n".join(lines)


def plan_text(items: Sequence[PlanItem], state_path: Optional[str] = None) -> str:
    lines = ["REVOCATION PLAN"]
    if not items:
        lines.append("  nothing to revoke: no vendor in the register needs action")
        return "\n".join(lines)
    header = f"{'PRI':<4}{'VENDOR':<31}{'ACTION':<40}{'ACCOUNTS':>8}"
    lines.append(header)
    lines.append("-" * len(header))
    for item in items:
        lines.append(
            f"{item.priority:<4}{_col(item.vendor_name, 31)}"
            f"{_col(item.label, 40)}{item.accounts:>8}"
        )
        lines.append(f"    {item.reason}")
    if state_path:
        lines.append("")
        lines.append(f"state file: {state_path}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]], classes: str = "") -> str:
    head = "".join(f"<th>{_esc(cell)}</th>" for cell in headers)
    body = []
    for row in rows:
        cells = "".join(f"<td>{cell}</td>" for cell in row)
        body.append(f"<tr>{cells}</tr>")
    return (
        f'<table class="{classes}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table>"
    )


def _score_bar(score: int, band: str) -> str:
    colour = BAND_COLOURS.get(band, "#475569")
    return (
        '<div class="bar"><span style="width:'
        f"{max(2, min(100, int(score)))}%;background:{colour}\"></span></div>"
        f'<span class="score">{int(score)}</span>'
    )


CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 40px 28px 64px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #1f2933; background: #f6f7f9; line-height: 1.5; }
.wrap { max-width: 1040px; margin: 0 auto; }
header { border-bottom: 3px solid #1f2933; padding-bottom: 16px; margin-bottom: 28px; }
.kicker { margin: 0; font-size: 12px; letter-spacing: .14em; text-transform: uppercase; color: #52606d; }
h1 { margin: 6px 0 4px; font-size: 30px; letter-spacing: -.01em; }
.meta { margin: 0; font-size: 13px; color: #52606d; }
.notice { display: inline-block; margin-top: 10px; padding: 3px 10px; border: 1px solid #b42318; border-radius: 999px; color: #b42318; font-size: 12px; font-weight: 600; }
.cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 30px; }
.card { background: #fff; border: 1px solid #d9e2ec; border-radius: 10px; padding: 14px 16px; }
.card .label { font-size: 11px; letter-spacing: .1em; text-transform: uppercase; color: #52606d; }
.card .value { font-size: 26px; font-weight: 700; margin-top: 4px; }
.card .sub { font-size: 12px; color: #52606d; margin-top: 2px; }
h2 { font-size: 17px; margin: 34px 0 10px; padding-bottom: 6px; border-bottom: 1px solid #d9e2ec; }
h3 { font-size: 14px; margin: 22px 0 6px; }
table { width: 100%; border-collapse: collapse; background: #fff; font-size: 13px; border: 1px solid #d9e2ec; border-radius: 8px; overflow: hidden; }
th { text-align: left; font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: #52606d; background: #eef2f6; padding: 9px 10px; border-bottom: 1px solid #d9e2ec; }
td { padding: 9px 10px; border-bottom: 1px solid #eef2f6; vertical-align: top; }
tr:last-child td { border-bottom: none; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.bar { display: inline-block; width: 84px; height: 8px; background: #e4e9f0; border-radius: 4px; vertical-align: middle; overflow: hidden; }
.bar span { display: block; height: 100%; }
.score { display: inline-block; width: 28px; text-align: right; font-variant-numeric: tabular-nums; font-weight: 600; margin-left: 6px; }
.pill { display: inline-block; padding: 1px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; white-space: nowrap; }
.muted { color: #52606d; }
.note { background: #fff; border-left: 3px solid #0e7490; padding: 10px 14px; font-size: 13px; margin: 8px 0; }
ul { margin: 6px 0 0 18px; padding: 0; }
li { margin: 3px 0; font-size: 13px; }
footer { margin-top: 40px; padding-top: 14px; border-top: 1px solid #d9e2ec; font-size: 12px; color: #52606d; }
@media print { body { background: #fff; padding: 0; } .card, table { break-inside: avoid; } }
"""


def to_html(
    payload: Dict[str, object],
    blast: Optional[BlastResult] = None,
    plan: Optional[Sequence[PlanItem]] = None,
    notice: str = "",
) -> str:
    summary = payload["summary"]
    bands = summary["by_band"]
    findings = summary["findings"]
    worst = payload["vendors"][0] if payload["vendors"] else None

    cards = [
        ("Vendors in register", f"{summary['vendors']}", f"{summary['vendors_with_personal_data']} can reach personal information"),
        ("Open findings", f"{summary['findings_total']}", f"{findings['P1']} P1, {findings['P2']} P2, {findings['P3']} P3"),
        ("Highest score", f"{summary['max_score']}", _esc(worst["vendor_name"]) if worst else ""),
        ("Records in reach", f"{summary['records_in_reach']:,}", f"{bands.get('critical', 0)} critical, {bands.get('high', 0)} high"),
    ]
    card_html = "".join(
        f'<div class="card"><div class="label">{_esc(label)}</div>'
        f'<div class="value">{_esc(value)}</div><div class="sub">{sub}</div></div>'
        for label, value, sub in cards
    )

    vendor_rows = []
    for vendor in payload["vendors"]:
        band = vendor["band"]
        vendor_rows.append(
            [
                _score_bar(vendor["score"], band),
                f'<span class="pill" style="background:{BAND_COLOURS.get(band, "#475569")}">{_esc(band)}</span>',
                f'<strong>{_esc(vendor["vendor_name"])}</strong><br><span class="muted">{_esc(vendor["service"])}</span>',
                _esc(vendor["access"]["label"])
                + (
                    ""
                    if vendor["access"]["mfa"]
                    else '<br><span class="muted">no MFA</span>'
                )
                + (
                    ""
                    if vendor["access"]["individual_accounts"]
                    else '<br><span class="muted">shared accounts</span>'
                ),
                f'<span class="num">{vendor["data"]["record_estimate"]:,}</span>',
                _esc(vendor["status"]),
            ]
        )

    finding_rows = []
    for finding in payload["findings"]:
        colour = PRIORITY_COLOURS.get(finding["priority"], "#475569")
        finding_rows.append(
            [
                f'<span class="mono">{_esc(finding["id"])}</span>',
                f'<span class="pill" style="background:{colour}">{_esc(finding["priority"])}</span>',
                _esc(finding["vendor_name"]),
                f'<strong>{_esc(finding["title"])}</strong><br><span class="muted">{_esc(finding["detail"])}</span>',
                f'<span class="muted">{_esc("; ".join(finding["controls"]))}</span>',
            ]
        )

    sections = [
        "<h2>Vendors, worst first</h2>",
        _table(
            ["Score", "Band", "Vendor", "Access", "Records", "Status"],
            vendor_rows,
        ),
        "<h2>Findings</h2>",
        _table(["ID", "PRI", "Vendor", "What and why", "Controls"], finding_rows)
        if finding_rows
        else '<p class="note">No findings. The register meets the policy as written.</p>',
    ]

    if blast is not None:
        obligations = []
        for obligation in blast.obligations:
            obligations.append(
                [
                    f'<span class="mono">{_esc(obligation["id"])}</span>',
                    f'<strong>{_esc(obligation["title"])}</strong><br><span class="muted">{_esc(obligation["notes"])}</span>',
                    _esc(obligation["basis"]),
                    f'<span class="mono">{_esc(obligation["due"] or "as directed")}</span><br><span class="muted">{_esc(obligation["window"])}</span>',
                    _esc(obligation["owner"]),
                ]
            )
        checklist_items = "".join(
            f"<li><strong>{_esc(item['id'])}</strong> {_esc(item['item'])} "
            f'<span class="muted">- {_esc(item["basis"])}, {_esc(item["where"])}</span></li>'
            for item in blast.checklist
        )
        downstream = ""
        if blast.downstream:
            downstream = "<h3>Downstream controllers</h3>" + _table(
                ["Controller", "Relationship", "Data", "Records"],
                [
                    [
                        _esc(item["name"]),
                        _esc(item["relationship"]),
                        _esc(", ".join(item["data_categories"])),
                        f'<span class="num">{item["record_estimate"]:,}</span>',
                    ]
                    for item in blast.downstream
                ],
            )
        notes = "".join(f"<li>{_esc(note)}</li>" for note in blast.notes)
        sections.extend(
            [
                f"<h2>Breach drill: {_esc(blast.vendor_name)}</h2>",
                f'<p class="muted">Discovered {_esc(blast.discovered)}. Data in scope: '
                f'{_esc(", ".join(blast.categories) or "none recorded")}. '
                f'Records: {blast.direct_records:,} direct + {blast.downstream_records:,} '
                f'downstream = {blast.total_records:,}.</p>',
                downstream,
                "<h3>Obligations</h3>",
                _table(["ID", "Duty", "Basis", "Due", "Owner"], obligations),
                "<h3>Notification checklist</h3>",
                f"<ul>{checklist_items}</ul>",
                "<h3>Notes</h3>",
                f"<ul>{notes}</ul>",
            ]
        )

    if plan:
        plan_rows = [
            [
                f'<span class="pill" style="background:{PRIORITY_COLOURS.get(item.priority, "#475569")}">{_esc(item.priority)}</span>',
                _esc(item.vendor_name),
                _esc(item.label),
                f'<span class="num">{item.accounts}</span>',
                f'<span class="muted">{_esc(item.reason)}</span>',
            ]
            for item in plan
        ]
        sections.extend(
            [
                "<h2>Revocation plan</h2>",
                _table(["PRI", "Vendor", "Action", "Accounts", "Reason"], plan_rows),
            ]
        )

    notice_html = f'<span class="notice">{_esc(notice)}</span>' if notice else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VendorScope - {_esc(payload["organisation"])}</title>
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
<header>
<p class="kicker">VendorScope - third-party access exposure</p>
<h1>{_esc(payload["organisation"])}</h1>
<p class="meta">Generated {_esc(payload["generated_at"])} - register {_esc(payload["sources"]["inventory"])} - policy {_esc(payload["sources"]["policy"])} - regulator {_esc(payload["regulator"])}</p>
{notice_html}
</header>
<section class="cards">{card_html}</section>
{''.join(sections)}
<footer>
<p>Scores are the sum of named factors, printed in the JSON output, and capped at 100. Bands: 75+ critical, 50-74 high, 25-49 medium, below 25 low.</p>
<p>POPIA sets no fixed hour count for a s22 notification: the due dates above come from this organisation's own SLA, and the clause is printed next to each duty.</p>
</footer>
</div>
</body>
</html>
"""
