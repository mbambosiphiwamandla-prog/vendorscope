"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import List, Optional, Sequence

from . import __version__, graph, obligations, policy as policy_mod, report, revoke, scoring
from .model import Inventory, Policy, ValidationError, load_inventory, load_policy

PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(PACKAGE_DIR)
DEFAULT_INVENTORY = os.path.join(REPO_DIR, "data", "demo", "vendors.json")
DEFAULT_POLICY = os.path.join(REPO_DIR, "data", "demo", "policy.json")
DEFAULT_STATE = "revocation-state.json"


def _load(args: argparse.Namespace):
    inventory = load_inventory(args.inventory)
    policy = load_policy(args.policy)
    return inventory, policy


def _write(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _audit(inventory: Inventory, policy: Policy):
    results = scoring.score_inventory(inventory, policy)
    findings = policy_mod.evaluate(inventory, policy)
    return results, findings


def cmd_audit(args: argparse.Namespace) -> int:
    inventory, policy = _load(args)
    results, findings = _audit(inventory, policy)
    payload = report.audit_payload(inventory, policy, results, findings)

    if args.format == "json":
        print(report.to_json(payload))
    elif args.format == "sarif":
        print(json.dumps(report.to_sarif(inventory, findings), indent=2))
    else:
        print(report.audit_text(payload))

    if args.html:
        _write(args.html, report.to_html(payload, notice="Synthetic demo data" if "demo" in inventory.source else ""))
        print(f"\nHTML report written to {args.html}", file=sys.stderr)

    if args.fail_on:
        thresholds = {"P1": ("P1",), "P2": ("P1", "P2"), "P3": ("P1", "P2", "P3")}
        failing = [
            finding
            for finding in findings
            if finding.priority in thresholds[args.fail_on]
        ]
        if failing:
            print(
                f"\n{len(failing)} finding(s) at or above {args.fail_on}: failing as asked",
                file=sys.stderr,
            )
            return 1
    return 0


def cmd_blast(args: argparse.Namespace) -> int:
    inventory, policy = _load(args)
    result = obligations.blast_radius(
        inventory, args.vendor, args.discovered, policy
    )
    if args.format == "json":
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print(report.blast_text(result))
    if args.html:
        results, findings = _audit(inventory, policy)
        payload = report.audit_payload(inventory, policy, results, findings)
        _write(
            args.html,
            report.to_html(
                payload,
                blast=result,
                plan=revoke.build_plan(inventory, policy),
                notice="Synthetic demo data" if "demo" in inventory.source else "",
            ),
        )
        print(f"\nHTML report written to {args.html}", file=sys.stderr)
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    inventory, policy = _load(args)
    plan = revoke.build_plan(inventory, policy)
    summary = None
    if args.apply:
        summary = revoke.apply_plan(plan, args.state)
    if args.format == "json":
        payload = {
            "planned": [item.as_dict() for item in plan],
            "applied": summary,
            "state_path": args.state,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(report.plan_text(plan, args.state if args.apply else None))
        if summary:
            print(
                f"\napplied {summary['added']} new item(s); "
                f"{summary['already_applied']} were already recorded; "
                f"{summary['total_applied']} in the state file"
            )
        elif plan:
            print("\nnothing was changed: add --apply to record this plan")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    inventory, policy = _load(args)
    plan = revoke.build_plan(inventory, policy)
    state = revoke.load_state(args.state)
    problems = revoke.verify_state(plan, state, inventory)
    if args.format == "json":
        print(
            json.dumps(
                {
                    "state_path": args.state,
                    "applied": len(state.get("applied", [])),
                    "planned": len(plan),
                    "problems": problems,
                    "ok": not problems,
                },
                indent=2,
            )
        )
    else:
        if not problems:
            print(
                f"verified: {len(state.get('applied', []))} item(s) applied, "
                f"{len(plan)} still planned, nothing regressed"
            )
        else:
            print(f"{len(problems)} problem(s) in {args.state}:")
            for problem in problems:
                print(f"  - {problem}")
    return 0 if not problems else 1


def cmd_report(args: argparse.Namespace) -> int:
    inventory, policy = _load(args)
    results, findings = _audit(inventory, policy)
    payload = report.audit_payload(inventory, policy, results, findings)
    blast = None
    if args.vendor:
        blast = obligations.blast_radius(
            inventory, args.vendor, args.discovered, policy
        )
    plan = revoke.build_plan(inventory, policy)
    _write(
        args.out,
        report.to_html(
            payload,
            blast=blast,
            plan=plan,
            notice="Synthetic demo data" if "demo" in inventory.source else "",
        ),
    )
    print(f"HTML report written to {args.out}")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    inventory = load_inventory(args.inventory)
    policy = load_policy(args.policy)
    results, findings = _audit(inventory, policy)
    payload = report.audit_payload(inventory, policy, results, findings)
    print(report.audit_text(payload))
    print()
    worst = payload["vendors"][0]["vendor_id"] if payload["vendors"] else None
    if worst:
        blast = obligations.blast_radius(
            inventory, worst, "2026-12-18T09:00+02:00", policy
        )
        print(report.blast_text(blast))
        print()
    print(report.plan_text(revoke.build_plan(inventory, policy)))
    print()
    print("demo is read-only: nothing was revoked and no file was written")
    return 0


def cmd_harness(args: argparse.Namespace) -> int:
    from . import harness

    return harness.run(verbose=not args.quiet)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vendorscope",
        description="Third-party access exposure: score the vendor register, drill a "
        "breach, plan revocations, and produce evidence for POPIA s19, s21, s22 and s72.",
    )
    parser.add_argument(
        "--version", action="version", version=f"vendorscope {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="score every vendor and list findings")
    audit.add_argument("--inventory", default=DEFAULT_INVENTORY)
    audit.add_argument("--policy", default=DEFAULT_POLICY)
    audit.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    audit.add_argument("--html", metavar="PATH", help="also write the HTML report")
    audit.add_argument(
        "--fail-on",
        choices=("P1", "P2", "P3"),
        help="exit 1 when a finding at or above this priority exists",
    )
    audit.set_defaults(func=cmd_audit)

    blast = sub.add_parser("blast", help="run a breach drill for one vendor")
    blast.add_argument("--vendor", required=True)
    blast.add_argument(
        "--discovered",
        required=True,
        help="when the compromise was discovered, ISO 8601 (2026-12-18T09:00+02:00)",
    )
    blast.add_argument("--inventory", default=DEFAULT_INVENTORY)
    blast.add_argument("--policy", default=DEFAULT_POLICY)
    blast.add_argument("--format", choices=("text", "json"), default="text")
    blast.add_argument("--html", metavar="PATH")
    blast.set_defaults(func=cmd_blast)

    revoke_cmd = sub.add_parser("revoke", help="plan revocations, or record them with --apply")
    revoke_cmd.add_argument("--inventory", default=DEFAULT_INVENTORY)
    revoke_cmd.add_argument("--policy", default=DEFAULT_POLICY)
    revoke_cmd.add_argument("--state", default=DEFAULT_STATE)
    revoke_cmd.add_argument("--apply", action="store_true")
    revoke_cmd.add_argument("--format", choices=("text", "json"), default="text")
    revoke_cmd.set_defaults(func=cmd_revoke)

    verify = sub.add_parser("verify", help="check the revocation state against the register")
    verify.add_argument("--inventory", default=DEFAULT_INVENTORY)
    verify.add_argument("--policy", default=DEFAULT_POLICY)
    verify.add_argument("--state", default=DEFAULT_STATE)
    verify.add_argument("--format", choices=("text", "json"), default="text")
    verify.set_defaults(func=cmd_verify)

    report_cmd = sub.add_parser("report", help="write the HTML report")
    report_cmd.add_argument("--out", default="vendorscope-report.html")
    report_cmd.add_argument("--inventory", default=DEFAULT_INVENTORY)
    report_cmd.add_argument("--policy", default=DEFAULT_POLICY)
    report_cmd.add_argument("--vendor", help="also include a breach drill for this vendor")
    report_cmd.add_argument("--discovered", default="2026-12-18T09:00+02:00")
    report_cmd.set_defaults(func=cmd_report)

    demo = sub.add_parser("demo", help="run the whole demo on the bundled synthetic register")
    demo.add_argument("--inventory", default=DEFAULT_INVENTORY)
    demo.add_argument("--policy", default=DEFAULT_POLICY)
    demo.set_defaults(func=cmd_demo)

    harness_cmd = sub.add_parser("harness", help="run the scenario harness")
    harness_cmd.add_argument("--quiet", action="store_true")
    harness_cmd.set_defaults(func=cmd_harness)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ValidationError as exc:
        print("invalid input:", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
